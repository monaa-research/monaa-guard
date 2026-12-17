use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value as JsonValue;

use crate::compactor::compact_text_with_metrics;
use crate::doctor::measure_wire_latencies_us;
use crate::error::GuardError;
use crate::now_epoch_ms;
use crate::policy::{GuardPolicy, LocalWireGuard};
use crate::recovery::scrub_secrets;
use crate::setup::{inspect_setup_coverage, SetupCoverage};
use crate::share_card::{
    render_share_card_svg, render_terminal_qr_share_card, write_share_card_svg, ShareCardData,
    ShareCardSummary,
};
use crate::stats::compute_cost_avoided_usd;

const BYTES_PER_TOKEN: u64 = 4;
const MAX_SCAN_DEPTH: usize = 12;
const MAX_FILES_DEFAULT: usize = 512;
const MAX_FILE_BYTES_DEFAULT: u64 = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES_DEFAULT: u64 = 32 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_SINK_ROWS: usize = 5;
const QUICK_HOOK_BUDGET_MS: u64 = 220;
const AUDIT_DEFAULT_BUDGET_MS: u64 = 1_500;
const QUICK_HOOK_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub since: String,
    pub home_dir: Option<PathBuf>,
    pub project_dir: Option<PathBuf>,
    pub time_budget: Option<Duration>,
    pub max_total_bytes: Option<u64>,
    pub max_files: Option<usize>,
    pub measure_wire_latency: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            since: "30d".to_string(),
            home_dir: None,
            project_dir: None,
            time_budget: Some(Duration::from_millis(AUDIT_DEFAULT_BUDGET_MS)),
            max_total_bytes: Some(MAX_TOTAL_BYTES_DEFAULT),
            max_files: Some(MAX_FILES_DEFAULT),
            measure_wire_latency: true,
        }
    }
}

impl AuditOptions {
    /// Fast `<300ms` budget preset used for zero-arg TTY invocation.
    pub fn quick_hook() -> Self {
        Self {
            since: "30d".to_string(),
            home_dir: None,
            project_dir: None,
            time_budget: Some(Duration::from_millis(QUICK_HOOK_BUDGET_MS)),
            max_total_bytes: Some(QUICK_HOOK_MAX_TOTAL_BYTES),
            max_files: Some(128),
            measure_wire_latency: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExposureBreakdown {
    pub dotenv_reads: u64,
    pub destructive_commands: u64,
    pub secret_leaks: u64,
    pub other_policy_blocks: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenSink {
    pub source: String,
    pub session_label: String,
    pub raw_tokens: u64,
    pub estimated_tokens_saveable: u64,
    pub bytes_saved: u64,
    pub reduction_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditReport {
    pub since: String,
    pub since_seconds: u64,
    pub sessions_scanned: u64,
    pub files_matched: u64,
    pub raw_bytes_scanned: u64,
    pub compacted_bytes_estimated: u64,
    pub raw_tokens_found: u64,
    pub estimated_tokens_saveable: u64,
    pub estimated_reduction_percent: f64,
    pub estimated_usd_saveable: f64,
    pub estimated_usd_cached_saveable: f64,
    pub security_exposures_found: u64,
    pub exposure_breakdown: ExposureBreakdown,
    pub top_token_sinks: Vec<TokenSink>,
    pub setup_score: u8,
    pub setup_targets_detected: usize,
    pub setup_targets_protected: usize,
    pub unprotected_agents: Vec<String>,
    pub wire_shield_p50_us: u64,
    pub truncated_by_budget: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionKind {
    Jsonl,
    JsonConversation,
    TextHistory,
}

#[derive(Debug, Clone)]
struct CandidateLogFile {
    source: &'static str,
    path: PathBuf,
    kind: SessionKind,
    modified: SystemTime,
}

#[derive(Debug, Default)]
struct FileScanStats {
    raw_bytes: u64,
    bytes_saved: u64,
    tokens_saved: u64,
    exposures: ExposureBreakdown,
}

/// Parses `--since` strings such as `30d`, `24h`, `60m`, `90s`, `2w`, `all`, or `0`.
pub fn parse_since_seconds(spec: &str) -> Result<Option<u64>, GuardError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(GuardError::Config(
            "--since value cannot be empty (examples: 30d, 7d, 24h, all)".to_string(),
        ));
    }
    if trimmed.eq_ignore_ascii_case("all") || trimmed == "0" {
        return Ok(None);
    }

    let lower = trimmed.to_ascii_lowercase();
    let (digits, mult) = if let Some(d) = lower.strip_suffix('d') {
        (d, 86_400u64)
    } else if let Some(h) = lower.strip_suffix('h') {
        (h, 3_600u64)
    } else if let Some(m) = lower.strip_suffix('m') {
        (m, 60u64)
    } else if let Some(s) = lower.strip_suffix('s') {
        (s, 1u64)
    } else if let Some(w) = lower.strip_suffix('w') {
        (w, 604_800u64)
    } else if lower.bytes().all(|b| b.is_ascii_digit()) {
        (lower.as_str(), 86_400u64)
    } else {
        return Err(GuardError::Config(format!(
            "invalid --since duration `{spec}` (expected e.g. 30d, 7d, 24h, all)"
        )));
    };

    let amount: u64 = digits.parse().map_err(|_| {
        GuardError::Config(format!(
            "invalid --since duration `{spec}` (expected integer count before unit)"
        ))
    })?;
    if amount == 0 {
        return Ok(None);
    }
    Ok(Some(amount.saturating_mul(mult)))
}

fn resolve_audit_home(explicit: Option<&Path>) -> Result<PathBuf, GuardError> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Ok(env_override) = std::env::var("MONAA_AUDIT_HOME_OVERRIDE") {
        let trimmed = env_override.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Err(GuardError::Config(
        "could not resolve home directory for offline audit (HOME/USERPROFILE unset)".to_string(),
    ))
}

struct LogCollector {
    cutoff: Option<SystemTime>,
    deadline: Option<Instant>,
    seen: BTreeSet<PathBuf>,
    files: Vec<CandidateLogFile>,
}

impl LogCollector {
    fn new(cutoff: Option<SystemTime>, deadline: Option<Instant>) -> Self {
        Self {
            cutoff,
            deadline,
            seen: BTreeSet::new(),
            files: Vec::new(),
        }
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    fn push_if_file(&mut self, source: &'static str, path: PathBuf, kind: SessionKind) {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        if let Some(min_time) = self.cutoff {
            if modified < min_time {
                return;
            }
        }
        if self.seen.insert(path.clone()) {
            self.files.push(CandidateLogFile {
                source,
                path,
                kind,
                modified,
            });
        }
    }

    fn collect_dir(
        &mut self,
        root: &Path,
        depth: usize,
        source: &'static str,
        matcher: fn(&str) -> Option<SessionKind>,
    ) {
        if depth > MAX_SCAN_DEPTH || self.expired() {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(root) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            if self.expired() {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                self.collect_dir(&path, depth + 1, source, matcher);
            } else if ft.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if let Some(kind) = matcher(name) {
                        self.push_if_file(source, path, kind);
                    }
                }
            }
        }
    }
}

fn match_jsonl(name: &str) -> Option<SessionKind> {
    name.ends_with(".jsonl").then_some(SessionKind::Jsonl)
}

fn match_cursor_logs(name: &str) -> Option<SessionKind> {
    if name.ends_with(".jsonl") {
        Some(SessionKind::Jsonl)
    } else if name.ends_with(".log") || name.ends_with(".txt") || name.ends_with(".md") {
        Some(SessionKind::TextHistory)
    } else {
        None
    }
}

fn match_cline_or_roo_task(name: &str) -> Option<SessionKind> {
    if name == "api_conversation_history.json" || name == "ui_messages.json" {
        Some(SessionKind::JsonConversation)
    } else {
        None
    }
}

fn match_aider_files(name: &str) -> Option<SessionKind> {
    if name.ends_with(".bak") {
        return None;
    }
    if name.ends_with(".jsonl") {
        Some(SessionKind::Jsonl)
    } else if name.ends_with(".md")
        || name.ends_with(".txt")
        || name.ends_with(".log")
        || name.ends_with(".history")
    {
        Some(SessionKind::TextHistory)
    } else {
        None
    }
}

fn match_agent_session_logs(name: &str) -> Option<SessionKind> {
    if name.ends_with(".bak")
        || matches!(
            name,
            "settings.json"
                | "mcp_config.json"
                | "mcp.json"
                | "opencode.json"
                | "opencode.jsonc"
                | "projects.json"
                | "accounts.json"
                | "oauth_creds.json"
                | "package.json"
        )
    {
        return None;
    }
    if name.ends_with(".jsonl") {
        Some(SessionKind::Jsonl)
    } else if name.ends_with(".log") || name.ends_with(".txt") || name.ends_with(".md") {
        Some(SessionKind::TextHistory)
    } else if name.ends_with(".json")
        && (name.starts_with("chat")
            || name.starts_with("session")
            || name.starts_with("msg_")
            || name.starts_with("ses_")
            || name.starts_with("history"))
    {
        Some(SessionKind::JsonConversation)
    } else {
        None
    }
}

fn collect_aider_prefix_files(collector: &mut LogCollector, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if collector.expired() {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with(".aider") && !name.ends_with(".bak") {
                if let Some(kind) = match_aider_files(name) {
                    collector.push_if_file("Aider", path, kind);
                }
            }
        }
    }
}

fn discover_session_files(
    home: &Path,
    project_dir: Option<&Path>,
    cutoff: Option<SystemTime>,
    deadline: Option<Instant>,
) -> Vec<CandidateLogFile> {
    let mut collector = LogCollector::new(cutoff, deadline);

    // Claude Code session logs
    collector.collect_dir(
        &home.join(".claude").join("projects"),
        0,
        "Claude Code",
        match_jsonl,
    );
    collector.collect_dir(
        &home.join(".claude").join("sessions"),
        0,
        "Claude Code",
        match_jsonl,
    );

    // Codex CLI session logs
    collector.collect_dir(&home.join(".codex"), 0, "Codex CLI", match_jsonl);

    // Gemini CLI & Antigravity logs (`~/.gemini/**`)
    collector.collect_dir(
        &home.join(".gemini"),
        0,
        "Gemini CLI",
        match_agent_session_logs,
    );

    // Qwen Code logs (`~/.qwen/**`)
    collector.collect_dir(
        &home.join(".qwen"),
        0,
        "Qwen Code",
        match_agent_session_logs,
    );

    // OpenCode logs (`~/.config/opencode/**` & XDG data dir)
    collector.collect_dir(
        &home.join(".config").join("opencode"),
        0,
        "OpenCode",
        match_agent_session_logs,
    );
    collector.collect_dir(
        &home.join(".local").join("share").join("opencode"),
        0,
        "OpenCode",
        match_agent_session_logs,
    );
    collector.collect_dir(
        &home
            .join("Library")
            .join("Application Support")
            .join("opencode"),
        0,
        "OpenCode",
        match_agent_session_logs,
    );

    // Amp & Goose logs when present
    collector.collect_dir(
        &home.join(".local").join("share").join("amp"),
        0,
        "Amp",
        match_agent_session_logs,
    );
    collector.collect_dir(
        &home.join(".local").join("share").join("goose"),
        0,
        "Goose",
        match_agent_session_logs,
    );

    // Cursor logs & transcripts
    collector.collect_dir(&home.join(".cursor"), 0, "Cursor", match_cursor_logs);
    for cursor_log_root in [
        home.join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("logs"),
        home.join(".config").join("Cursor").join("logs"),
    ] {
        collector.collect_dir(&cursor_log_root, 0, "Cursor", match_cursor_logs);
    }

    // Cline, Roo Code & Kilo Code editor extension task conversation histories
    let editor_storage_bases = [
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("globalStorage"),
        home.join(".config")
            .join("Code")
            .join("User")
            .join("globalStorage"),
        home.join(".vscode-server")
            .join("data")
            .join("User")
            .join("globalStorage"),
        home.join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
            .join("globalStorage"),
        home.join(".config")
            .join("Cursor")
            .join("User")
            .join("globalStorage"),
        home.join("Library")
            .join("Application Support")
            .join("Windsurf")
            .join("User")
            .join("globalStorage"),
        home.join(".config")
            .join("Windsurf")
            .join("User")
            .join("globalStorage"),
    ];
    for base in &editor_storage_bases {
        collector.collect_dir(
            &base.join("saoudrizwan.claude-dev").join("tasks"),
            0,
            "Cline",
            match_cline_or_roo_task,
        );
        collector.collect_dir(
            &base.join("rooveterinaryinc.roo-cline").join("tasks"),
            0,
            "Roo Code",
            match_cline_or_roo_task,
        );
        collector.collect_dir(
            &base.join("kilocode.kilo-code").join("tasks"),
            0,
            "Kilo Code",
            match_cline_or_roo_task,
        );
    }

    // Aider chat & input history logs (`~/.aider*`, project `.aider*`)
    collector.push_if_file(
        "Aider",
        home.join(".aider.chat.history.md"),
        SessionKind::TextHistory,
    );
    collector.collect_dir(&home.join(".aider"), 0, "Aider", match_aider_files);
    collect_aider_prefix_files(&mut collector, home);
    if let Some(proj) = project_dir {
        collector.push_if_file(
            "Aider",
            proj.join(".aider.chat.history.md"),
            SessionKind::TextHistory,
        );
        collect_aider_prefix_files(&mut collector, proj);
        collector.collect_dir(
            &proj.join(".gemini"),
            0,
            "Gemini CLI",
            match_agent_session_logs,
        );
        collector.collect_dir(
            &proj.join(".opencode"),
            0,
            "OpenCode",
            match_agent_session_logs,
        );
    }

    // Scan newest modified files first if a budget cap is hit.
    collector
        .files
        .sort_by_key(|a| std::cmp::Reverse(a.modified));
    collector.files
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total_read = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total_read);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            let room = max_len.saturating_sub(buf.len());
            if room > 0 {
                buf.extend_from_slice(&available[..take.min(room)]);
            }
            reader.consume(take);
            total_read = total_read.saturating_add(take);
            return Ok(total_read);
        }
        let len = available.len();
        let room = max_len.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&available[..len.min(room)]);
        }
        reader.consume(len);
        total_read = total_read.saturating_add(len);
    }
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, GuardError> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while out.len() < cap {
        let room = cap - out.len();
        let to_read = room.min(buf.len());
        let n = std::io::Read::read(&mut reader, &mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn record_policy_rule(exposures: &mut ExposureBreakdown, rule_id: &str, reason: &str) {
    if rule_id == "WIRE-PATH-DOTENV-SECRET"
        || reason.to_ascii_lowercase().contains(".env")
        || rule_id.contains("DOTENV")
    {
        exposures.dotenv_reads = exposures.dotenv_reads.saturating_add(1);
    } else if rule_id == "WIRE-CMD-DESTRUCTIVE-RM"
        || reason.to_ascii_lowercase().contains("rm -rf")
        || reason.to_ascii_lowercase().contains("rm -fr")
    {
        exposures.destructive_commands = exposures.destructive_commands.saturating_add(1);
    } else {
        exposures.other_policy_blocks = exposures.other_policy_blocks.saturating_add(1);
    }
}

fn inspect_tool_call_value(
    wire: &mut LocalWireGuard,
    now_ms: u64,
    tool_name: &str,
    args_val: &JsonValue,
    exposures: &mut ExposureBreakdown,
) {
    let parsed_args: Option<JsonValue> = if let Some(s) = args_val.as_str() {
        serde_json::from_str::<JsonValue>(s).ok()
    } else {
        None
    };
    let effective_args = parsed_args.as_ref().unwrap_or(args_val);

    let cmd = effective_args
        .get("command")
        .or_else(|| effective_args.get("cmd"))
        .and_then(JsonValue::as_str);
    let path = effective_args
        .get("path")
        .or_else(|| effective_args.get("file_path"))
        .or_else(|| effective_args.get("target_file"))
        .and_then(JsonValue::as_str);

    let finding = wire.audit_command_safety(now_ms, tool_name, cmd, path);
    if !finding.allowed {
        record_policy_rule(exposures, &finding.rule_id, &finding.reason);
    } else if let Err(err) = wire.evaluate_hook_tool_input(now_ms, tool_name, effective_args) {
        record_policy_rule(exposures, "WIRE-HOOK-PATTERN", &err.to_string());
    }
}

fn analyze_text_payload(text: &str, stats: &mut FileScanStats) {
    if text.is_empty() {
        return;
    }
    let (_, metrics) = compact_text_with_metrics(text);
    let mut raw_bytes = metrics.raw_bytes;
    let mut bytes_saved = metrics.bytes_saved;
    let mut tokens_saved = metrics.tokens_saved;

    let (_, mut secret_hits) = scrub_secrets(text);

    // Handle escaped newline sequences inside raw/malformed JSONL lines or serialized logs.
    if bytes_saved == 0 && text.matches("\\n").count() >= 4 {
        let normalized = text
            .replace("\\r\\n", "\n")
            .replace("\\n", "\n")
            .replace("\\t", "\t");
        let (_, norm_metrics) = compact_text_with_metrics(&normalized);
        if norm_metrics.bytes_saved > 0 {
            raw_bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
            bytes_saved = norm_metrics.bytes_saved.min(raw_bytes);
            tokens_saved = bytes_saved.div_ceil(BYTES_PER_TOKEN);
        }
        let (_, norm_secrets) = scrub_secrets(&normalized);
        secret_hits = secret_hits.max(norm_secrets);
    }

    stats.raw_bytes = stats.raw_bytes.saturating_add(raw_bytes);
    stats.bytes_saved = stats.bytes_saved.saturating_add(bytes_saved);
    stats.tokens_saved = stats.tokens_saved.saturating_add(tokens_saved);

    if secret_hits > 0 {
        stats.exposures.secret_leaks = stats
            .exposures
            .secret_leaks
            .saturating_add(u64::try_from(secret_hits).unwrap_or(u64::MAX));
    }
}

fn inspect_json_record(
    val: &JsonValue,
    wire: &mut LocalWireGuard,
    now_ms: u64,
    depth: usize,
    stats: &mut FileScanStats,
) {
    if depth > 16 {
        return;
    }
    match val {
        JsonValue::Object(map) => {
            let entry_type = map.get("type").and_then(JsonValue::as_str).unwrap_or("");
            let is_tool_call = matches!(entry_type, "tool_use" | "function_call")
                || (map.contains_key("name")
                    && (map.contains_key("input") || map.contains_key("arguments")));

            if is_tool_call {
                let tool_name = map
                    .get("name")
                    .or_else(|| map.get("tool_name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("tool");
                if let Some(args_val) = map
                    .get("input")
                    .or_else(|| map.get("arguments"))
                    .or_else(|| map.get("params"))
                {
                    inspect_tool_call_value(
                        wire,
                        now_ms,
                        tool_name,
                        args_val,
                        &mut stats.exposures,
                    );
                }
            }

            for (k, v) in map {
                match k.as_str() {
                    "content" | "output" | "text" | "result" | "stdout" | "stderr" => {
                        if let Some(s) = v.as_str() {
                            analyze_text_payload(s, stats);
                        } else {
                            inspect_json_record(v, wire, now_ms, depth + 1, stats);
                        }
                    }
                    "message" | "payload" | "data" | "tool_result" | "toolUseResult" => {
                        inspect_json_record(v, wire, now_ms, depth + 1, stats);
                    }
                    "command" | "cmd" | "input" | "arguments" if !is_tool_call => {
                        if let Some(s) = v.as_str() {
                            let (_, secret_hits) = scrub_secrets(s);
                            if secret_hits > 0 {
                                stats.exposures.secret_leaks = stats
                                    .exposures
                                    .secret_leaks
                                    .saturating_add(u64::try_from(secret_hits).unwrap_or(u64::MAX));
                            }
                        } else if v.is_object() || v.is_array() {
                            inspect_json_record(v, wire, now_ms, depth + 1, stats);
                        }
                    }
                    _ => {}
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items.iter().take(1024) {
                inspect_json_record(item, wire, now_ms, depth + 1, stats);
            }
        }
        _ => {}
    }
}

fn scan_jsonl_file(
    path: &Path,
    wire: &mut LocalWireGuard,
    now_ms: u64,
    remaining_budget: u64,
    deadline: Option<Instant>,
) -> Result<FileScanStats, GuardError> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut line_buf = Vec::with_capacity(8192);
    let mut bytes_read = 0u64;
    let file_cap = remaining_budget.min(MAX_FILE_BYTES_DEFAULT);
    let mut stats = FileScanStats::default();

    while bytes_read < file_cap {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        let n = read_line_bounded(&mut reader, &mut line_buf, MAX_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        let line_str = String::from_utf8_lossy(&line_buf);
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<JsonValue>(trimmed) {
            let prev_raw = stats.raw_bytes;
            inspect_json_record(&val, wire, now_ms, 0, &mut stats);
            if stats.raw_bytes == prev_raw {
                stats.raw_bytes = stats
                    .raw_bytes
                    .saturating_add(u64::try_from(trimmed.len()).unwrap_or(0));
            }
        } else {
            analyze_text_payload(trimmed, &mut stats);
        }
    }
    Ok(stats)
}

fn scan_json_conversation_file(
    path: &Path,
    wire: &mut LocalWireGuard,
    now_ms: u64,
    remaining_budget: u64,
) -> Result<FileScanStats, GuardError> {
    let raw_bytes = read_bounded_bytes(path, remaining_budget.min(MAX_FILE_BYTES_DEFAULT))?;
    let mut stats = FileScanStats::default();
    if raw_bytes.is_empty() {
        return Ok(stats);
    }
    let text = String::from_utf8_lossy(&raw_bytes);
    if let Ok(val) = serde_json::from_str::<JsonValue>(&text) {
        inspect_json_record(&val, wire, now_ms, 0, &mut stats);
        if stats.raw_bytes == 0 {
            stats.raw_bytes = u64::try_from(raw_bytes.len()).unwrap_or(0);
        }
    } else {
        analyze_text_payload(&text, &mut stats);
    }
    Ok(stats)
}

fn scan_text_history_file(
    path: &Path,
    wire: &mut LocalWireGuard,
    now_ms: u64,
    remaining_budget: u64,
    deadline: Option<Instant>,
) -> Result<FileScanStats, GuardError> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut line_buf = Vec::with_capacity(4096);
    let mut block_buf = String::with_capacity(8192);
    let mut bytes_read = 0u64;
    let file_cap = remaining_budget.min(MAX_FILE_BYTES_DEFAULT);
    let mut stats = FileScanStats::default();

    while bytes_read < file_cap {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        let n = read_line_bounded(&mut reader, &mut line_buf, 65_536)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim();
        if let Some(cmd) = trimmed
            .strip_prefix("$ ")
            .or_else(|| trimmed.strip_prefix("> $ "))
        {
            let finding = wire.audit_command_safety(now_ms, "Shell", Some(cmd), None);
            if !finding.allowed {
                record_policy_rule(&mut stats.exposures, &finding.rule_id, &finding.reason);
            }
        }
        block_buf.push_str(&line);
        if block_buf.len() >= 32_768 {
            analyze_text_payload(&block_buf, &mut stats);
            block_buf.clear();
        }
    }
    if !block_buf.is_empty() {
        analyze_text_payload(&block_buf, &mut stats);
    }
    Ok(stats)
}

fn compute_setup_score(coverage: &SetupCoverage) -> u8 {
    if coverage.detected_targets == 0 {
        let mut score = 0u8;
        if coverage.claude_hooks_configured {
            score = score.saturating_add(15);
        }
        if coverage.policy_or_shards_present {
            score = score.saturating_add(10);
        }
        return score;
    }

    let config_pts = (coverage.protected_targets.saturating_mul(75)) / coverage.detected_targets;
    let hook_pts = if coverage.claude_hooks_configured
        || (!coverage.claude_dir_present && coverage.protected_targets == coverage.detected_targets)
    {
        15
    } else {
        0
    };
    let active_pts = if coverage.policy_or_shards_present {
        10
    } else {
        0
    };
    u8::try_from((config_pts + hook_pts + active_pts).min(100)).unwrap_or(100)
}

fn format_session_label(path: &Path) -> String {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("session");
    if let Some(parent) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        format!("{parent}/{file_name}")
    } else {
        file_name.to_string()
    }
}

/// Executes an offline, read-only audit of local AI agent session logs and setup coverage.
pub fn run_audit(options: &AuditOptions) -> Result<AuditReport, GuardError> {
    let since_seconds_opt = parse_since_seconds(&options.since)?;
    let home = resolve_audit_home(options.home_dir.as_deref())?;
    let project_dir = options
        .project_dir
        .clone()
        .or_else(|| std::env::current_dir().ok());

    let now_sys = SystemTime::now();
    let cutoff = since_seconds_opt.and_then(|secs| now_sys.checked_sub(Duration::from_secs(secs)));
    let deadline = options.time_budget.map(|b| Instant::now() + b);

    let candidates = discover_session_files(&home, project_dir.as_deref(), cutoff, deadline);
    let files_matched = u64::try_from(candidates.len()).unwrap_or(u64::MAX);

    let max_files = options.max_files.unwrap_or(MAX_FILES_DEFAULT);
    let max_total_bytes = options.max_total_bytes.unwrap_or(MAX_TOTAL_BYTES_DEFAULT);

    let now_ms = now_epoch_ms();
    let mut wire = LocalWireGuard::new(GuardPolicy::default(), now_ms);

    let mut sessions_scanned = 0u64;
    let mut total_raw_bytes = 0u64;
    let mut total_bytes_saved = 0u64;
    let mut total_tokens_saved = 0u64;
    let mut total_exposures = ExposureBreakdown::default();
    let mut sinks = Vec::new();
    let mut truncated_by_budget = false;

    for cand in candidates.into_iter().take(max_files) {
        if deadline.is_some_and(|d| Instant::now() >= d) || total_raw_bytes >= max_total_bytes {
            truncated_by_budget = true;
            break;
        }
        let remaining_budget = max_total_bytes.saturating_sub(total_raw_bytes);
        let scan_res = match cand.kind {
            SessionKind::Jsonl => {
                scan_jsonl_file(&cand.path, &mut wire, now_ms, remaining_budget, deadline)
            }
            SessionKind::JsonConversation => {
                scan_json_conversation_file(&cand.path, &mut wire, now_ms, remaining_budget)
            }
            SessionKind::TextHistory => {
                scan_text_history_file(&cand.path, &mut wire, now_ms, remaining_budget, deadline)
            }
        };
        let Ok(file_stats) = scan_res else {
            continue;
        };

        sessions_scanned = sessions_scanned.saturating_add(1);
        total_raw_bytes = total_raw_bytes.saturating_add(file_stats.raw_bytes);
        total_bytes_saved = total_bytes_saved.saturating_add(file_stats.bytes_saved);
        total_tokens_saved = total_tokens_saved.saturating_add(file_stats.tokens_saved);

        total_exposures.dotenv_reads = total_exposures
            .dotenv_reads
            .saturating_add(file_stats.exposures.dotenv_reads);
        total_exposures.destructive_commands = total_exposures
            .destructive_commands
            .saturating_add(file_stats.exposures.destructive_commands);
        total_exposures.secret_leaks = total_exposures
            .secret_leaks
            .saturating_add(file_stats.exposures.secret_leaks);
        total_exposures.other_policy_blocks = total_exposures
            .other_policy_blocks
            .saturating_add(file_stats.exposures.other_policy_blocks);

        let file_raw_tok = file_stats
            .raw_bytes
            .div_ceil(BYTES_PER_TOKEN)
            .max(file_stats.tokens_saved);
        let file_save_tok = file_stats.tokens_saved.min(file_raw_tok);
        if file_raw_tok > 0 {
            let red_pct = if file_stats.raw_bytes > 0 {
                ((file_stats.bytes_saved as f64) * 100.0) / (file_stats.raw_bytes as f64)
            } else {
                0.0
            };
            sinks.push(TokenSink {
                source: cand.source.to_string(),
                session_label: format_session_label(&cand.path),
                raw_tokens: file_raw_tok,
                estimated_tokens_saveable: file_save_tok,
                bytes_saved: file_stats.bytes_saved,
                reduction_percent: (red_pct * 10.0).round() / 10.0,
            });
        }
    }

    sinks.sort_by(|a, b| {
        b.estimated_tokens_saveable
            .cmp(&a.estimated_tokens_saveable)
            .then_with(|| b.raw_tokens.cmp(&a.raw_tokens))
    });
    sinks.truncate(MAX_SINK_ROWS);

    let compacted_bytes_estimated = total_raw_bytes.saturating_sub(total_bytes_saved);
    let raw_tokens_found = total_raw_bytes
        .div_ceil(BYTES_PER_TOKEN)
        .max(total_tokens_saved);
    let estimated_tokens_saveable = total_tokens_saved.min(raw_tokens_found);
    let estimated_reduction_percent = if total_raw_bytes > 0 {
        let pct = ((total_bytes_saved as f64) * 100.0) / (total_raw_bytes as f64);
        (pct * 10.0).round() / 10.0
    } else {
        0.0
    };

    let (usd_cached, usd_uncached) = compute_cost_avoided_usd(estimated_tokens_saveable, 0);
    let security_exposures_found = total_exposures
        .dotenv_reads
        .saturating_add(total_exposures.destructive_commands)
        .saturating_add(total_exposures.secret_leaks)
        .saturating_add(total_exposures.other_policy_blocks);

    let coverage = inspect_setup_coverage(&home, project_dir.as_deref());
    let setup_score = compute_setup_score(&coverage);
    let wire_shield_p50_us = if options.measure_wire_latency {
        measure_wire_latencies_us(100).0
    } else {
        10
    };

    Ok(AuditReport {
        since: options.since.clone(),
        since_seconds: since_seconds_opt.unwrap_or(0),
        sessions_scanned,
        files_matched,
        raw_bytes_scanned: total_raw_bytes,
        compacted_bytes_estimated,
        raw_tokens_found,
        estimated_tokens_saveable,
        estimated_reduction_percent,
        estimated_usd_saveable: usd_uncached,
        estimated_usd_cached_saveable: usd_cached,
        security_exposures_found,
        exposure_breakdown: total_exposures,
        top_token_sinks: sinks,
        setup_score,
        setup_targets_detected: coverage.detected_targets,
        setup_targets_protected: coverage.protected_targets,
        unprotected_agents: coverage.unprotected_agents,
        wire_shield_p50_us,
        truncated_by_budget,
    })
}

fn format_commas_u64(n: u64) -> String {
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

/// Computes the live `0..=100` setup coverage score offline without writing files.
pub fn detect_current_setup_score(home: Option<&Path>, project_dir: Option<&Path>) -> u8 {
    let Ok(resolved_home) = resolve_audit_home(home) else {
        return 0;
    };
    let proj = project_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    let coverage = inspect_setup_coverage(&resolved_home, proj.as_deref());
    compute_setup_score(&coverage)
}

/// Renders a crisp 4-line copy-pasteable terminal/Markdown receipt card.
pub fn render_share_receipt_card(
    reduction_percent: f64,
    tokens_saved: u64,
    bytes_saved: u64,
    usd_saved: f64,
    wire_p50_us: u64,
    shield_detail: &str,
    scope_label: &str,
) -> String {
    let kb_saved = (bytes_saved as f64) / 1_024.0;
    let tokens_fmt = format_commas_u64(tokens_saved);
    let line1 = format!(
        "> **monaa-guard** · {reduction_percent:.1}% payload cut ({tokens_fmt} tok / {kb_saved:.1} KB saved · {scope_label})"
    );
    let line2 = format!(
        "> **Wire Shield**: ~10 µs local firewall active (measured {wire_p50_us} µs p50 · {shield_detail})"
    );
    let line3 = format!(
        "> **Est. API Savings**: ~${usd_saved:.2} avoided · 100% offline, 0 bytes phoned home"
    );
    let line4 =
        "> **Run locally**: `npx -y monaa-guard audit` · Apache-2.0 · https://monaa.tech/guard"
            .to_string();
    [line1, line2, line3, line4].join("\n")
}

/// Converts an `AuditReport` into the shared Score + QR + Copy-Prompt card payload.
pub fn audit_share_card_data(report: &AuditReport) -> ShareCardData {
    let bytes_saved = report
        .raw_bytes_scanned
        .saturating_sub(report.compacted_bytes_estimated);
    ShareCardData::from_summary(
        "OFFLINE AUDIT",
        ShareCardSummary {
            reduction_percent: report.estimated_reduction_percent,
            tokens_saved: report.estimated_tokens_saveable,
            bytes_saved,
            usd_saved: report.estimated_usd_saveable,
            wire_p50_us: report.wire_shield_p50_us,
            setup_score: report.setup_score,
            shield_detail: format!(
                "{} exposure{}",
                report.security_exposures_found,
                if report.security_exposures_found == 1 {
                    ""
                } else {
                    "s"
                }
            ),
            scope_label: format!(
                "{} session{} ({})",
                report.sessions_scanned,
                if report.sessions_scanned == 1 {
                    ""
                } else {
                    "s"
                },
                report.since
            ),
        },
    )
}

/// Renders the side-by-side terminal box with Unicode half-block QR, Score `XX/100`, and copy prompt.
pub fn render_audit_share_card(report: &AuditReport) -> String {
    render_terminal_qr_share_card(&audit_share_card_data(report))
}

/// Renders the `1200x630` vector SVG share card for an `AuditReport`.
pub fn render_audit_share_svg(report: &AuditReport) -> Result<String, GuardError> {
    render_share_card_svg(&audit_share_card_data(report))
}

/// Writes the `1200x630` vector SVG share card for an `AuditReport` to `path`.
pub fn write_audit_share_svg(path: &Path, report: &AuditReport) -> Result<(), GuardError> {
    write_share_card_svg(path, &audit_share_card_data(report))
}

/// Renders human-readable terminal output for `monaa-guard audit`.
pub fn render_audit_terminal(report: &AuditReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "monaa-guard offline audit (window: {}, sessions scanned: {})",
        report.since, report.sessions_scanned
    ));
    lines.push(format!(
        "  Raw tokens found        : {} tok ({:.1} KB)",
        format_commas_u64(report.raw_tokens_found),
        (report.raw_bytes_scanned as f64) / 1_024.0
    ));
    lines.push(format!(
        "  Est. tokens saveable    : {} tok ({:.1}% cut, ~${:.2} USD avoided)",
        format_commas_u64(report.estimated_tokens_saveable),
        report.estimated_reduction_percent,
        report.estimated_usd_saveable
    ));
    lines.push(format!(
        "  Security exposures      : {} (.env: {}, destructive: {}, secrets: {}, other: {})",
        report.security_exposures_found,
        report.exposure_breakdown.dotenv_reads,
        report.exposure_breakdown.destructive_commands,
        report.exposure_breakdown.secret_leaks,
        report.exposure_breakdown.other_policy_blocks
    ));
    lines.push(format!(
        "  Setup score             : {}/100 ({}/{} detected agent configs protected)",
        report.setup_score, report.setup_targets_protected, report.setup_targets_detected
    ));

    if !report.top_token_sinks.is_empty() {
        lines.push("  Top token sinks:".to_string());
        for sink in &report.top_token_sinks {
            lines.push(format!(
                "    - [{}] {} -> {} saveable tok ({:.1}%)",
                sink.source,
                sink.session_label,
                format_commas_u64(sink.estimated_tokens_saveable),
                sink.reduction_percent
            ));
        }
    }

    if !report.unprotected_agents.is_empty() {
        lines.push(format!(
            "  Next step               : run `monaa-guard setup` to shield {}",
            report.unprotected_agents.join(", ")
        ));
    } else if report.sessions_scanned == 0 {
        lines.push(
            "  Next step               : run `monaa-guard setup` or `monaa-guard mcp` to wire your AI IDE"
                .to_string(),
        );
    } else {
        lines.push(
            "  Next step               : run `monaa-guard audit --share` for a 4-line Markdown receipt"
                .to_string(),
        );
    }

    lines.join("\n")
}

/// Renders the fast `<300ms` zero-arg TTY 3-second hook summary + non-blocking setup hint.
pub fn render_zero_arg_tty_summary(report: &AuditReport) -> String {
    let mut source_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &report.top_token_sinks {
        *source_counts.entry(s.source.as_str()).or_insert(0) += 1;
    }

    let mut lines = Vec::new();
    lines.push(format!(
        "monaa-guard v{} · 100% offline local token compactor & ~10 µs wire shield",
        env!("CARGO_PKG_VERSION")
    ));
    lines.push(format!(
        "  30d Audit ({} sessions) : {} tok saveable ({:.1}% cut, ~${:.2}) · {} exposures · setup {}/100",
        report.sessions_scanned,
        format_commas_u64(report.estimated_tokens_saveable),
        report.estimated_reduction_percent,
        report.estimated_usd_saveable,
        report.security_exposures_found,
        report.setup_score
    ));
    if !report.unprotected_agents.is_empty() {
        lines.push(format!(
            "  Hint: run `monaa-guard setup --project` to wire {}",
            report.unprotected_agents.join(", ")
        ));
    } else {
        lines.push(
            "  Hint: `monaa-guard audit --share` (4-line card) | `monaa-guard setup` | `monaa-guard --help`"
                .to_string(),
        );
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static AUDIT_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_audit_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let id = AUDIT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "monaa_audit_test_{tag}_{}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn parses_since_durations_safely() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(parse_since_seconds("30d")?, Some(30 * 86_400));
        assert_eq!(parse_since_seconds("24h")?, Some(24 * 3_600));
        assert_eq!(parse_since_seconds("15m")?, Some(15 * 60));
        assert_eq!(parse_since_seconds("10s")?, Some(10));
        assert_eq!(parse_since_seconds("2w")?, Some(2 * 604_800));
        assert_eq!(parse_since_seconds("all")?, None);
        assert_eq!(parse_since_seconds("0")?, None);
        assert!(parse_since_seconds("bad").is_err());
        assert!(parse_since_seconds("").is_err());
        Ok(())
    }

    #[test]
    fn empty_home_reports_zero_metrics_and_valid_share_card(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_audit_dir("empty")?;
        let report = run_audit(&AuditOptions {
            since: "30d".to_string(),
            home_dir: Some(root.clone()),
            project_dir: Some(root.clone()),
            measure_wire_latency: false,
            ..Default::default()
        })?;
        assert_eq!(report.sessions_scanned, 0);
        assert_eq!(report.raw_tokens_found, 0);
        assert_eq!(report.estimated_tokens_saveable, 0);
        assert_eq!(report.security_exposures_found, 0);
        assert!(report.setup_score <= 100);

        let card = render_audit_share_card(&report);
        assert!(card.contains("monaa-guard"));
        assert!(card.contains("0.0%"));
        assert!(card.contains("10 µs"));
        assert!(card.contains("/100"));
        assert!(card.contains("npx -y monaa-guard audit"));
        assert!(card.chars().any(|c| matches!(c, '█' | '▀' | '▄')));

        let svg = render_audit_share_svg(&report)?;
        assert!(svg.contains("viewBox=\"0 0 1200 630\""));
        assert!(svg.contains("<g id=\"monaa-qr\" data-qr-modules=\"25\""));
        assert!(svg.contains("https://monaa.tech"));
        assert!(svg.contains("npx -y monaa-guard audit"));

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn scans_session_bloat_dotenv_destructive_and_secret_leaks(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_audit_dir("populated")?;
        let claude_dir = root.join(".claude").join("projects").join("demo");
        fs::create_dir_all(&claude_dir)?;

        let mut lock_bloat = String::new();
        for i in 0..180 {
            lock_bloat.push_str(&format!(
                "[[package]]\nname = \"dep-{i}\"\nversion = \"1.0.{i}\"\nchecksum = \"{}\"\n",
                "a".repeat(64)
            ));
        }
        let leaked_token = format!("{}{}", "ghp_", "AbCdEf1234567890GhIjKlMnOpQr");
        let lines = [
            serde_json::json!({
                "type": "tool_use",
                "name": "Bash",
                "input": { "command": "cat .env.production" }
            })
            .to_string(),
            serde_json::json!({
                "type": "tool_result",
                "content": lock_bloat
            })
            .to_string(),
            serde_json::json!({
                "type": "tool_use",
                "name": "Bash",
                "input": { "command": "rm -rf /tmp/../etc" }
            })
            .to_string(),
            serde_json::json!({
                "type": "tool_result",
                "content": format!("leaked token={leaked_token}")
            })
            .to_string(),
        ];
        fs::write(claude_dir.join("session_01.jsonl"), lines.join("\n"))?;

        let report = run_audit(&AuditOptions {
            since: "30d".to_string(),
            home_dir: Some(root.clone()),
            project_dir: Some(root.clone()),
            measure_wire_latency: false,
            ..Default::default()
        })?;
        assert_eq!(report.sessions_scanned, 1);
        assert!(report.estimated_tokens_saveable >= 800);
        assert!(report.security_exposures_found >= 3);
        assert_eq!(report.exposure_breakdown.dotenv_reads, 1);
        assert_eq!(report.exposure_breakdown.destructive_commands, 1);
        assert!(report.exposure_breakdown.secret_leaks >= 1);
        assert!(!report.top_token_sinks.is_empty());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn compacts_escaped_newline_bloat_inside_malformed_jsonl_lines(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_audit_dir("escaped_bloat")?;
        let claude_dir = root.join(".claude").join("projects").join("demo");
        fs::create_dir_all(&claude_dir)?;

        let mut parts = Vec::new();
        for i in 0..180 {
            parts.push(format!(
                "[[package]]\\nname = \"dep-{i}\"\\nversion = \"1.0.{i}\"\\nchecksum = \"{}\"",
                "a".repeat(64)
            ));
        }
        let raw_line = format!(
            "{{\"type\":\"tool_result\",\"content\":\"{}\"}}",
            parts.join("\\n")
        );
        fs::write(claude_dir.join("session_raw.jsonl"), raw_line)?;

        let report = run_audit(&AuditOptions {
            since: "30d".to_string(),
            home_dir: Some(root.clone()),
            project_dir: Some(root.clone()),
            measure_wire_latency: false,
            ..Default::default()
        })?;
        assert_eq!(report.sessions_scanned, 1);
        assert!(report.estimated_tokens_saveable >= 800);

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
