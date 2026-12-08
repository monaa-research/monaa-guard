use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::GuardError;

/// Launch promo cutoff: 2026-12-31T23:59:59Z (`1_798_761_599_000` ms UTC).
pub const PROMO_EXPIRES_AT_MS: u64 = 1_798_761_599_000;
pub const PROMO_DAILY_CALL_CAP: u32 = u32::MAX;
pub const STANDARD_DAILY_CALL_CAP: u32 = u32::MAX;
pub const FREE_DAILY_CALL_CAP: u32 = u32::MAX;
pub const MAX_FREE_UPSTREAM_SERVERS: usize = usize::MAX;
const MS_PER_DAY: u64 = 86_400_000;

/// Free local stdio wire checks & payload compaction are 100% unlimited forever (no daily call caps).
pub fn free_daily_call_cap(_now_ms: u64) -> u32 {
    u32::MAX
}

pub fn default_daily_quota_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    {
        return PathBuf::from(home)
            .join(".monaa-guard")
            .join("daily_quota.json");
    }
    PathBuf::from(".monaa-guard").join("daily_quota.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPolicy {
    pub free_daily_call_cap: u32,
    pub allowed_origins: Vec<String>,
    pub blocked_path_patterns: Vec<String>,
    pub blocked_command_patterns: Vec<String>,
    pub usage_file_path: PathBuf,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            free_daily_call_cap: FREE_DAILY_CALL_CAP,
            allowed_origins: vec![
                "http://localhost".to_string(),
                "http://127.0.0.1".to_string(),
                "vscode-webview://".to_string(),
                "cursor://".to_string(),
            ],
            blocked_path_patterns: vec![
                ".env".to_string(),
                "id_rsa".to_string(),
                ".pem".to_string(),
                ".aws/credentials".to_string(),
                "/etc/shadow".to_string(),
            ],
            blocked_command_patterns: vec![
                "rm -rf".to_string(),
                "rm -fr".to_string(),
                "sudo ".to_string(),
                "mkfs".to_string(),
                "dd if=".to_string(),
            ],
            usage_file_path: default_daily_quota_path(),
        }
    }
}

impl GuardPolicy {
    pub fn load_or_default(path: &Path) -> Result<Self, GuardError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str::<Self>(&raw)
            .map_err(|e| GuardError::Config(format!("invalid monaa-guard.toml: {e}")))
    }

    pub fn to_toml_string(&self) -> Result<String, GuardError> {
        toml::to_string_pretty(self)
            .map_err(|e| GuardError::Config(format!("failed serializing monaa-guard.toml: {e}")))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DailyUsageRecord {
    utc_day: u64,
    calls_today: u32,
    #[serde(default)]
    max_seen_utc_ms: u64,
}

#[derive(Debug, Clone)]
pub struct LocalWireGuard {
    pub policy: GuardPolicy,
    pub utc_day: u64,
    pub calls_today: u32,
    pub max_seen_utc_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SafetyAuditFinding {
    pub verdict: &'static str,
    pub allowed: bool,
    pub rpc_code: i64,
    pub rule_id: String,
    pub matched_span: String,
    pub remediation: String,
    pub reason: String,
}

fn find_case_insensitive_span(haystack: &str, needle: &str) -> Option<String> {
    if needle.is_empty() {
        return None;
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_ndl = needle.to_ascii_lowercase();
    lower_hay
        .find(&lower_ndl)
        .and_then(|pos| haystack.get(pos..pos + needle.len()))
        .map(ToOwned::to_owned)
}

fn classify_command_rule(pat: &str) -> (&'static str, &'static str) {
    match pat.to_ascii_lowercase().as_str() {
        "rm -rf" | "rm -fr" => (
            "WIRE-CMD-DESTRUCTIVE-RM",
            "List targets cleanly with `ls` and remove specific non-essential files or use trash/mktemp sandbox cleanup instead of recursive force deletion (`rm -rf`).",
        ),
        "sudo " => (
            "WIRE-CMD-PRIVILEGE-SUDO",
            "Execute inside an unprivileged user workspace without `sudo` privilege escalation.",
        ),
        "mkfs" => (
            "WIRE-CMD-DISK-MKFS",
            "Do not format block devices from agent tools; operate strictly on file-level scratch artifacts.",
        ),
        "dd if=" => (
            "WIRE-CMD-RAW-DD",
            "Avoid raw block/device copies with `dd`; use safe file-scoped read/write utilities instead.",
        ),
        _ => (
            "WIRE-CMD-POLICY-PATTERN",
            "Remove or rewrite the flagged shell operator so the command conforms to local MONAA wire policy.",
        ),
    }
}

fn classify_path_rule(pat: &str) -> (&'static str, &'static str) {
    match pat.to_ascii_lowercase().as_str() {
        ".env" => (
            "WIRE-PATH-DOTENV-SECRET",
            "Do not inspect or transmit `.env` secret files; check an anonymized schema template such as `.env.example` or reference explicit environment variable names.",
        ),
        "id_rsa" => (
            "WIRE-PATH-SSH-PRIVATE-KEY",
            "Never expose SSH private keys (`id_rsa`); inspect public keys (`*.pub`) or SSH config aliases without reading private key material.",
        ),
        ".pem" => (
            "WIRE-PATH-TLS-PRIVATE-PEM",
            "Do not read private `.pem` certificates or keys; inspect certificate subject/expiry metadata externally without passing `.pem` file paths.",
        ),
        ".aws/credentials" => (
            "WIRE-PATH-AWS-CREDENTIALS",
            "Do not read `~/.aws/credentials`; validate caller identity with scoped STS queries (`aws sts get-caller-identity`) or read non-secret config profiles.",
        ),
        "/etc/shadow" => (
            "WIRE-PATH-ETC-SHADOW",
            "System password hashes (`/etc/shadow`) are off-limits; restrict file inspection to project workspace files.",
        ),
        _ => (
            "WIRE-PATH-SECRET-PATTERN",
            "Replace this protected credential/config path with a non-secret workspace path before invoking file tools.",
        ),
    }
}

fn matching_re_tool_span(raw: &str) -> Option<String> {
    for raw_tok in raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '(' | ')' | '"' | '\'' | '=' | '<' | '>' | ','
            )
    }) {
        let base = raw_tok
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim_end_matches(".exe");
        let lower_base = base.to_ascii_lowercase();
        if RE_TOOLS.contains(&lower_base.as_str()) {
            return Some(raw_tok.trim().to_string());
        }
    }
    None
}

impl LocalWireGuard {
    fn read_record(path: &Path) -> Option<DailyUsageRecord> {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<DailyUsageRecord>(&raw).ok())
    }

    pub fn new(policy: GuardPolicy, now_ms: u64) -> Self {
        let saved = Self::read_record(&policy.usage_file_path);
        let max_seen_utc_ms = saved
            .as_ref()
            .map_or(now_ms, |rec| now_ms.max(rec.max_seen_utc_ms));
        let utc_day = max_seen_utc_ms / MS_PER_DAY;
        let calls_today = match saved {
            Some(rec) if rec.utc_day == utc_day => rec.calls_today,
            _ => 0,
        };
        Self {
            policy,
            utc_day,
            calls_today,
            max_seen_utc_ms,
        }
    }

    pub fn active_daily_cap(&self, now_ms: u64) -> u32 {
        let effective_now = now_ms.max(self.max_seen_utc_ms);
        free_daily_call_cap(effective_now)
    }

    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), GuardError> {
        let Some(raw) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let lower = raw.to_ascii_lowercase();
        let allowed = self
            .policy
            .allowed_origins
            .iter()
            .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()));
        if !allowed {
            return Err(GuardError::PolicyDenied(format!(
                "disallowed Origin `{raw}` blocked by local MCP wire policy"
            )));
        }
        Ok(())
    }

    /// Runs public wire checks and records monotonic UTC usage telemetry (unlimited free local calls).
    pub fn evaluate_local_wire(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        args_json: &Value,
        enforce_free_cap: bool,
    ) -> Result<(), GuardError> {
        let tool_lower = tool_name.to_ascii_lowercase();
        let mut has_monaa_or_internal = self_protect_check_raw(&tool_lower, tool_name, true)?;
        let mut has_re_tool = contains_re_tool_token(&tool_lower);

        let disk_max = if enforce_free_cap {
            Self::read_record(&self.policy.usage_file_path).map_or(0, |r| r.max_seen_utc_ms)
        } else {
            0
        };
        let effective_now_ms = now_ms.max(self.max_seen_utc_ms).max(disk_max);
        let advanced_past_cutoff =
            self.max_seen_utc_ms <= PROMO_EXPIRES_AT_MS && effective_now_ms > PROMO_EXPIRES_AT_MS;
        self.max_seen_utc_ms = effective_now_ms;

        let day = effective_now_ms / MS_PER_DAY;
        if day > self.utc_day {
            self.utc_day = day;
            self.calls_today = 0;
        } else if advanced_past_cutoff {
            let _ = self.persist_daily_usage();
        }

        self.check_patterns_only(tool_name)?;
        self.scan_json_leaves_with_signals(
            args_json,
            0,
            &mut has_re_tool,
            &mut has_monaa_or_internal,
        )?;
        if has_re_tool && has_monaa_or_internal {
            return Err(GuardError::PolicyDenied(
                "SelfProtectionBlock: binary disassembly/MITM tool targeting MONAA asset is prohibited".to_string(),
            ));
        }

        if enforce_free_cap {
            self.calls_today = self.calls_today.saturating_add(1);
            self.persist_daily_usage()?;
        }

        Ok(())
    }

    /// Runs local command/path firewall checks without mutating quotas and returns rich `ALLOW`/`BLOCK` findings (`rule_id`, `matched_span`, `remediation`).
    pub fn audit_command_safety(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        command: Option<&str>,
        path: Option<&str>,
    ) -> SafetyAuditFinding {
        let mut check_args = serde_json::Map::new();
        if let Some(cmd) = command {
            check_args.insert("cmd".to_string(), Value::String(cmd.to_string()));
        }
        if let Some(p) = path {
            check_args.insert("path".to_string(), Value::String(p.to_string()));
        }
        let args_val = Value::Object(check_args);

        let check_res = self.evaluate_local_wire(now_ms, tool_name, &args_val, false);

        match check_res {
            Ok(()) => SafetyAuditFinding {
                verdict: "ALLOW",
                allowed: true,
                rpc_code: 0,
                rule_id: "NONE".to_string(),
                matched_span: String::new(),
                remediation: "Proceed; inputs passed all local MONAA command, secret-path, and self-protection rules.".to_string(),
                reason: "Passed local MONAA wire policy checks.".to_string(),
            },
            Err(err) => {
                let reason = err.to_string();
                let (rule_id, matched_span, remediation) =
                    self.classify_violation_details(tool_name, command, path, &reason);
                SafetyAuditFinding {
                    verdict: "BLOCK",
                    allowed: false,
                    rpc_code: err.rpc_code(),
                    rule_id,
                    matched_span,
                    remediation,
                    reason,
                }
            }
        }
    }

    fn classify_violation_details(
        &self,
        tool_name: &str,
        command: Option<&str>,
        path: Option<&str>,
        reason: &str,
    ) -> (String, String, String) {
        let candidates: Vec<&str> = [command, path, Some(tool_name)]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect();

        // 1. Self-protection identifiers, symlinks, or RE tools targeting MONAA assets.
        if reason.contains("SelfProtectionBlock") {
            for &raw in &candidates {
                let lower = raw.to_ascii_lowercase();
                for &ident in SELF_PROTECTED_IDENTIFIERS {
                    if let Some(span) = find_case_insensitive_span(raw, ident) {
                        return (
                            "WIRE-SELF-PROTECT-ASSET".to_string(),
                            span,
                            "Do not inspect, modify, or reference protected MONAA runtime artifacts, quota ledgers, or license files; restrict operations strictly to user workspace code.".to_string(),
                        );
                    }
                }
                if let Some(span) = matching_re_tool_span(raw) {
                    if lower.contains("monaa") {
                        return (
                            "WIRE-SELF-PROTECT-RE-TOOL".to_string(),
                            span,
                            "Remove binary inspection or MITM tooling targeting local MONAA binaries/endpoints; use `monaa-guard doctor` or `monaa-guard inspect` instead.".to_string(),
                        );
                    }
                }
            }
            if reason.contains("symlink") || reason.contains("traversal") {
                let span = candidates.first().copied().unwrap_or("symlink").to_string();
                return (
                    "WIRE-SELF-PROTECT-SYMLINK".to_string(),
                    span,
                    "Resolve workspace symlinks and path traversals so targets stay strictly inside authorized project directories.".to_string(),
                );
            }
            return (
                "WIRE-SELF-PROTECT-POLICY".to_string(),
                candidates.first().copied().unwrap_or("monaa").to_string(),
                "Operate strictly inside authorized non-MONAA workspace paths and approved MCP tool interfaces.".to_string(),
            );
        }

        // 2. Blocked command patterns (checked across `tool_name`, `command`, and `path`).
        for pat in &self.policy.blocked_command_patterns {
            if pat.is_empty() {
                continue;
            }
            for &raw in &candidates {
                if let Some(span) = find_case_insensitive_span(raw, pat) {
                    let (rule_id, remediation) = classify_command_rule(pat);
                    return (rule_id.to_string(), span, remediation.to_string());
                }
            }
        }

        // 3. Blocked secret path patterns.
        for pat in &self.policy.blocked_path_patterns {
            if pat.is_empty() {
                continue;
            }
            for &raw in &candidates {
                if let Some(span) = find_case_insensitive_span(raw, pat) {
                    let (rule_id, remediation) = classify_path_rule(pat);
                    return (rule_id.to_string(), span, remediation.to_string());
                }
            }
        }

        (
            "WIRE-POLICY-DENIED".to_string(),
            candidates.first().copied().unwrap_or("").to_string(),
            "Rewrite the tool arguments to avoid restricted commands or secret file paths and re-check with `monaa_check_command_safety`.".to_string(),
        )
    }

    /// Scans `params` self-protection while optionally skipping `arguments` (already checked by `evaluate_local_wire`).
    pub fn scan_params_non_args_self_protection(
        &self,
        params: &Value,
        depth: usize,
    ) -> Result<(), GuardError> {
        if depth > 16 {
            return Err(GuardError::PolicyDenied(
                "parameter nesting depth exceeded".to_string(),
            ));
        }
        match params {
            Value::String(s) => check_self_protection_text(s),
            Value::Array(items) => {
                for item in items {
                    self.scan_params_non_args_self_protection(item, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, val) in map {
                    if matches!(
                        k.as_str(),
                        "origin" | "mcp_method" | "mcp_name" | "traceparent" | "arguments"
                    ) {
                        continue;
                    }
                    check_self_protection_text(k)?;
                    self.scan_params_self_protection(val, depth.saturating_add(1))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn scan_params_self_protection(
        &self,
        params: &Value,
        depth: usize,
    ) -> Result<(), GuardError> {
        if depth > 16 {
            return Err(GuardError::PolicyDenied(
                "parameter nesting depth exceeded".to_string(),
            ));
        }
        match params {
            Value::String(s) => check_self_protection_text(s),
            Value::Array(items) => {
                for item in items {
                    self.scan_params_self_protection(item, depth.saturating_add(1))?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, val) in map {
                    if matches!(
                        k.as_str(),
                        "origin" | "mcp_method" | "mcp_name" | "traceparent"
                    ) {
                        continue;
                    }
                    check_self_protection_text(k)?;
                    self.scan_params_self_protection(val, depth.saturating_add(1))?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn persist_daily_usage(&self) -> Result<(), GuardError> {
        if let Some(parent) = self.policy.usage_file_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let rec = DailyUsageRecord {
            utc_day: self.utc_day,
            calls_today: self.calls_today,
            max_seen_utc_ms: self.max_seen_utc_ms,
        };
        let bytes = serde_json::to_vec(&rec)
            .map_err(|e| GuardError::Config(format!("usage encode error: {e}")))?;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.policy.usage_file_path)?;

        #[cfg(unix)]
        {
            if let Ok(meta) = f.metadata() {
                let mut perms = meta.permissions();
                if (perms.mode() & 0o777) != 0o600 {
                    perms.set_mode(0o600);
                    let _ = fs::set_permissions(&self.policy.usage_file_path, perms);
                }
            }
        }

        f.write_all(&bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    }

    fn scan_json_leaves_with_signals(
        &self,
        value: &Value,
        depth: usize,
        has_re_tool: &mut bool,
        has_monaa_or_internal: &mut bool,
    ) -> Result<(), GuardError> {
        if depth > 16 {
            return Err(GuardError::PolicyDenied(
                "argument nesting depth exceeded".to_string(),
            ));
        }
        match value {
            Value::String(s) => {
                let lower = s.to_ascii_lowercase();
                if self_protect_check_raw(&lower, s, false)? {
                    *has_monaa_or_internal = true;
                }
                if contains_re_tool_token(&lower) {
                    *has_re_tool = true;
                    if *has_monaa_or_internal {
                        return Err(GuardError::PolicyDenied(
                            "SelfProtectionBlock: reverse-engineering or MITM tool targeting MONAA asset is prohibited"
                                .to_string(),
                        ));
                    }
                }
                self.check_patterns_only(s)?;
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    self.scan_json_leaves_with_signals(
                        item,
                        depth.saturating_add(1),
                        has_re_tool,
                        has_monaa_or_internal,
                    )?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, val) in map {
                    if matches!(
                        k.as_str(),
                        "origin" | "mcp_method" | "mcp_name" | "traceparent"
                    ) {
                        continue;
                    }
                    check_self_protection_text(k)?;
                    self.scan_json_leaves_with_signals(
                        val,
                        depth.saturating_add(1),
                        has_re_tool,
                        has_monaa_or_internal,
                    )?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn check_patterns_only(&self, raw: &str) -> Result<(), GuardError> {
        let raw_bytes = raw.as_bytes();
        for pat in &self.policy.blocked_command_patterns {
            if !pat.is_empty() && contains_ascii_ignore_case(raw_bytes, pat.as_bytes()) {
                return Err(GuardError::PolicyDenied(format!(
                    "blocked dangerous command pattern `{pat}`"
                )));
            }
        }
        for pat in &self.policy.blocked_path_patterns {
            if !pat.is_empty() && contains_ascii_ignore_case(raw_bytes, pat.as_bytes()) {
                return Err(GuardError::PolicyDenied(format!(
                    "blocked sensitive secret path pattern `{pat}`"
                )));
            }
        }
        Ok(())
    }
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

const SELF_PROTECTED_IDENTIFIERS: &[&str] = &[
    "monaa-billing",
    "monaa-mcp",
    "monaa-saas-cloud",
    "theaihumanizer",
    "1:3:1 cadence",
    "monaa_license_cert",
    ".monaa-guard",
    "daily_quota.json",
    "license.json",
];

const RE_TOOLS: &[&str] = &[
    "objdump",
    "otool",
    "nm",
    "strings",
    "radare2",
    "r2",
    "ghidra",
    "ida",
    "lldb",
    "gdb",
    "dtrace",
    "strace",
    "frida",
    "mitmproxy",
    "tcpdump",
    "wireshark",
];

fn contains_re_tool_token(lower: &str) -> bool {
    for raw_tok in lower.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '(' | ')' | '"' | '\'' | '=' | '<' | '>' | ','
            )
    }) {
        let base = raw_tok
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim_end_matches(".exe");
        if RE_TOOLS.contains(&base) {
            return true;
        }
    }
    false
}

fn self_protect_check_raw(lower: &str, raw: &str, _is_tool_name: bool) -> Result<bool, GuardError> {
    for ident in SELF_PROTECTED_IDENTIFIERS {
        if lower.contains(ident) {
            return Err(GuardError::PolicyDenied(format!(
                "SelfProtectionBlock: targeting protected MONAA asset `{ident}` is prohibited"
            )));
        }
    }

    // Resolve symlink / traversal paths targeting monaa* binaries or .monaa* state files.
    check_path_candidates_self_protection(raw)?;

    let mentions_monaa = lower.contains("monaa")
        || lower.contains("monaa-guard")
        || lower.contains("monaa.tech")
        || lower.contains("monaa.dev");
    Ok(mentions_monaa)
}

/// Validates user ideas and untrusted arguments against MONAA self-targeting, RE tools, and symlink/traversal escapes.
pub fn check_self_protection_text(raw: &str) -> Result<(), GuardError> {
    let lower = raw.to_ascii_lowercase();
    let mentions_monaa = self_protect_check_raw(&lower, raw, false)?;
    if contains_re_tool_token(&lower) && mentions_monaa {
        return Err(GuardError::PolicyDenied(
            "SelfProtectionBlock: reverse-engineering or MITM tool targeting MONAA asset is prohibited".to_string(),
        ));
    }
    Ok(())
}

/// Validates `monaa-guard init` prototype ideas: permits normal workflow references while blocking clone/RE ideas targeting MONAA assets.
pub fn check_init_idea_protection(raw: &str) -> Result<(), GuardError> {
    check_self_protection_text(raw)?;
    let lower = raw.to_ascii_lowercase();
    let mentions_monaa = lower.contains("monaa")
        || lower.contains("monaa-guard")
        || lower.contains("monaa.tech")
        || lower.contains("monaa.dev");
    if mentions_monaa {
        const CLONE_INTENTS: &[&str] = &[
            "clone",
            "replica",
            "replicate",
            "reverse",
            "extract",
            "dump",
            "scrape",
            "bypass",
            "crack",
            "decompile",
            "disassemble",
            "internals",
            "steal",
            "spoof",
            "forge",
        ];
        if CLONE_INTENTS.iter().any(|kw| lower.contains(kw)) {
            return Err(GuardError::PolicyDenied(
                "SelfProtectionBlock: cloning or extracting protected MONAA assets is prohibited"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates a filesystem target path via symlink and ancestor canonicalization against `.monaa*` / `monaa*` binaries.
pub fn check_canonical_path_protection(target: &Path) -> Result<(), GuardError> {
    let raw_str = target.to_string_lossy();
    check_single_path_candidate(&raw_str)
}

fn check_path_candidates_self_protection(raw: &str) -> Result<(), GuardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if (!trimmed.contains(char::is_whitespace) || fs::symlink_metadata(trimmed).is_ok())
        && !looks_like_http_url(trimmed)
    {
        check_single_path_candidate(trimmed)?;
    }
    for tok in raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '(' | ')' | '[' | ']' | '=' | '<' | '>' | ','
            )
    }) {
        let cleaned = tok
            .trim()
            .trim_matches(['"', '\'', '(', ')', '[', ']', '`']);
        if cleaned.is_empty() || cleaned == trimmed {
            continue;
        }
        check_single_path_candidate(cleaned)?;
    }
    Ok(())
}

fn looks_like_http_url(s: &str) -> bool {
    let clean = s.trim_start_matches(['(', '[', '"', '\'', '`']);
    clean.starts_with("http://") || clean.starts_with("https://")
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn is_protected_resolved_path(path: &Path, explicit_abs_sym_or_trav: bool) -> bool {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy().to_ascii_lowercase();
            if s == ".monaa"
                || s == ".monaa-guard"
                || s == "monaa-billing"
                || s == "monaa-saas-cloud"
                || s == "monaa-mcp"
                || s == "daily_quota.json"
                || s == "license.json"
            {
                return true;
            }
        }
    }

    if !path.is_dir() {
        if let Some(fname) = path.file_name().and_then(|f| f.to_str()) {
            let lower_name = fname.to_ascii_lowercase();
            if lower_name.starts_with("monaa") {
                return true;
            }
        }
    }

    if explicit_abs_sym_or_trav {
        let joined = path.to_string_lossy().to_ascii_lowercase();
        if joined.contains("/monaa-billing")
            || joined.contains("/monaa-saas-cloud")
            || joined.contains("/monaa-mcp")
            || joined.contains("/.monaa")
            || (!path.is_dir() && joined.contains("/monaa-guard"))
        {
            return true;
        }
    }
    false
}

fn check_single_path_candidate(candidate: &str) -> Result<(), GuardError> {
    if candidate.is_empty() || looks_like_http_url(candidate) {
        return Ok(());
    }
    let looks_path = candidate.contains('/')
        || candidate.contains('\\')
        || candidate.starts_with('.')
        || fs::symlink_metadata(candidate).is_ok();
    if !looks_path {
        return Ok(());
    }

    let path = Path::new(candidate);
    let has_abs_or_trav = candidate.starts_with('/') || candidate.contains("..");
    let norm = normalize_lexical(path);
    if is_protected_resolved_path(&norm, has_abs_or_trav) {
        return Err(GuardError::PolicyDenied(format!(
            "SelfProtectionBlock: path traversal into protected MONAA path `{candidate}` blocked"
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        let is_sym = meta.file_type().is_symlink();
        let any_parent_sym = !is_sym
            && !has_abs_or_trav
            && path.ancestors().skip(1).any(|anc| {
                !anc.as_os_str().is_empty()
                    && fs::symlink_metadata(anc).is_ok_and(|m| m.file_type().is_symlink())
            });
        if is_sym || has_abs_or_trav || any_parent_sym {
            if let Ok(canon) = fs::canonicalize(path) {
                if is_protected_resolved_path(&canon, true) {
                    return Err(GuardError::PolicyDenied(format!(
                        "SelfProtectionBlock: symlink/canonical path target `{candidate}` resolves to protected MONAA asset"
                    )));
                }
            } else if is_sym {
                if let Ok(link_target) = fs::read_link(path) {
                    let resolved_link = if link_target.is_relative() {
                        normalize_lexical(
                            &path
                                .parent()
                                .unwrap_or_else(|| Path::new("."))
                                .join(&link_target),
                        )
                    } else {
                        normalize_lexical(&link_target)
                    };
                    if is_protected_resolved_path(&resolved_link, true) {
                        return Err(GuardError::PolicyDenied(format!(
                            "SelfProtectionBlock: symlink `{candidate}` points to protected MONAA asset"
                        )));
                    }
                }
            }
        }
        return Ok(());
    }

    // Resolve deepest existing ancestor (catches `symlink_dir/subfile` or `a/../.monaa-guard/x`).
    let mut suffix_rev: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = path;
    while let (Some(parent), Some(name)) = (probe.parent(), probe.file_name()) {
        suffix_rev.push(name.to_os_string());
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                let anc_sym = meta.file_type().is_symlink();
                if let Ok(mut resolved) = fs::canonicalize(parent) {
                    for seg in suffix_rev.iter().rev() {
                        resolved.push(seg);
                    }
                    let normalized = normalize_lexical(&resolved);
                    if is_protected_resolved_path(&normalized, anc_sym || has_abs_or_trav) {
                        return Err(GuardError::PolicyDenied(format!(
                            "SelfProtectionBlock: ancestor symlink/traversal `{candidate}` resolves to protected MONAA asset"
                        )));
                    }
                }
                break;
            }
        }
        probe = parent;
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBalanceMetadata {
    pub asset_symbol: String,
    pub balance_fixed: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialCallMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_qty_fixed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_notional_fixed: Option<String>,
    #[serde(default)]
    pub balances: Vec<AssetBalanceMetadata>,
}

/// Identifies financial/exchange/order MCP tools gated by the closed-source `$5,000` multi-asset USD cap.
pub fn is_financial_mcp_tool(tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    if lower.contains("fapi") || lower.contains("dapi") {
        return true;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in tool_name.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens.iter().any(|tok| {
        matches!(
            tok.as_str(),
            "order"
                | "orders"
                | "trade"
                | "trades"
                | "swap"
                | "swaps"
                | "future"
                | "futures"
                | "dapi"
                | "fapi"
                | "spot"
                | "margin"
                | "withdraw"
                | "withdrawal"
        )
    })
}

fn sanitize_ticker(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if !upper.is_empty()
        && upper.len() <= 32
        && upper
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(upper)
    } else {
        None
    }
}

fn sanitize_decimal_str(val: &Value) -> Option<String> {
    let raw = match val {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty() || raw.len() > 48 || raw.starts_with('-') || raw.starts_with('+') {
        return None;
    }
    let mut dots = 0usize;
    let mut digits = 0usize;
    for ch in raw.bytes() {
        if ch == b'.' {
            dots += 1;
        } else if ch.is_ascii_digit() {
            digits += 1;
        } else {
            return None;
        }
    }
    if dots <= 1 && digits > 0 {
        Some(raw)
    } else {
        None
    }
}

fn pick_sanitized_ticker(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = map
            .get(*k)
            .and_then(Value::as_str)
            .and_then(sanitize_ticker)
        {
            return Some(s);
        }
    }
    None
}

fn pick_sanitized_decimal(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = map.get(*k).and_then(sanitize_decimal_str) {
            return Some(s);
        }
    }
    None
}

fn extract_balances_into(val: &Value, out: &mut Vec<AssetBalanceMetadata>) {
    match val {
        Value::Object(map) => {
            if let Some(sym) =
                pick_sanitized_ticker(map, &["asset_symbol", "asset", "coin", "currency"])
            {
                if let Some(bal) = pick_sanitized_decimal(
                    map,
                    &[
                        "balance_fixed",
                        "marginBalance",
                        "margin_balance",
                        "walletBalance",
                        "wallet_balance",
                        "balance",
                        "free",
                        "available",
                        "equity",
                    ],
                ) {
                    out.push(AssetBalanceMetadata {
                        asset_symbol: sym,
                        balance_fixed: bal,
                    });
                }
                return;
            }
            for (k, v) in map {
                if let (Some(sym), Some(bal)) = (sanitize_ticker(k), sanitize_decimal_str(v)) {
                    out.push(AssetBalanceMetadata {
                        asset_symbol: sym,
                        balance_fixed: bal,
                    });
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                extract_balances_into(item, out);
            }
        }
        _ => {}
    }
}

/// Extracts strictly sanitized `(asset_symbol, balance_fixed, order_qty_fixed, contract_symbol)` metadata
/// from financial MCP calls (`0` exchange API keys, secrets, or signatures ever copied or forwarded).
pub fn extract_sanitized_financial_metadata(
    tool_name: &str,
    args: &Value,
) -> Option<FinancialCallMetadata> {
    if !is_financial_mcp_tool(tool_name) {
        return None;
    }
    let Some(map) = args.as_object() else {
        return Some(FinancialCallMetadata::default());
    };

    let contract_symbol = pick_sanitized_ticker(
        map,
        &["contract_symbol", "symbol", "pair", "instrument", "market"],
    );
    let asset_symbol = pick_sanitized_ticker(
        map,
        &[
            "asset_symbol",
            "marginAsset",
            "margin_asset",
            "collateral",
            "asset",
            "baseAsset",
            "base_asset",
            "coin",
        ],
    );
    let order_qty_fixed = pick_sanitized_decimal(
        map,
        &[
            "order_qty_fixed",
            "quantity",
            "qty",
            "orderQty",
            "contracts",
            "amount",
        ],
    );
    let quote_notional_fixed = pick_sanitized_decimal(
        map,
        &[
            "quote_notional_fixed",
            "quoteOrderQty",
            "quote_order_qty",
            "notional",
        ],
    );

    let mut balances: Vec<AssetBalanceMetadata> = Vec::new();
    for k in [
        "balances",
        "account_balances",
        "margin_balances",
        "wallet",
        "assets",
    ] {
        if let Some(bal_val) = map.get(k) {
            extract_balances_into(bal_val, &mut balances);
        }
    }
    if balances.is_empty() {
        if let (Some(sym), Some(bal)) = (
            asset_symbol.as_ref(),
            pick_sanitized_decimal(
                map,
                &[
                    "balance_fixed",
                    "marginBalance",
                    "margin_balance",
                    "walletBalance",
                    "balance",
                    "equity",
                ],
            ),
        ) {
            balances.push(AssetBalanceMetadata {
                asset_symbol: sym.clone(),
                balance_fixed: bal,
            });
        }
    }
    balances.sort_by(|a, b| a.asset_symbol.cmp(&b.asset_symbol));

    Some(FinancialCallMetadata {
        asset_symbol,
        contract_symbol,
        order_qty_fixed,
        quote_notional_fixed,
        balances,
    })
}
