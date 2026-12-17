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
const MAX_WIRE_SCAN_DEPTH: usize = 16;
const MAX_WIRE_SCAN_NODES: usize = 4_096;
const MAX_WIRE_SCAN_STRING_BYTES: usize = 2_097_152;
const MAX_SYMLINK_HOPS: usize = 8;
const MAX_SHELL_WRAPPER_DEPTH: usize = 4;
const MAX_SHELL_SEGMENTS: usize = 128;
const MAX_SHELL_TOKENS: usize = 512;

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
                "id_ed25519".to_string(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicySource {
    MonaaGuardToml,
    BuiltInDefaults,
    CallerSupplied,
}

impl PolicySource {
    #[inline]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MonaaGuardToml => "monaa-guard.toml",
            Self::BuiltInDefaults => "built_in_defaults",
            Self::CallerSupplied => "caller_supplied",
        }
    }
}

impl GuardPolicy {
    pub(crate) fn load_or_default_with_source(
        path: &Path,
    ) -> Result<(Self, PolicySource), GuardError> {
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Self::default(), PolicySource::BuiltInDefaults));
            }
            Err(e) => return Err(GuardError::Io(e)),
        };
        let policy = toml::from_str::<Self>(&raw)
            .map_err(|e| GuardError::Config(format!("invalid monaa-guard.toml: {e}")))?;
        Ok((policy, PolicySource::MonaaGuardToml))
    }

    pub fn load_or_default(path: &Path) -> Result<Self, GuardError> {
        Self::load_or_default_with_source(path).map(|(policy, _)| policy)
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

fn find_command_pattern_span(haystack: &str, needle: &str) -> Option<String> {
    let pos = find_cmd_pattern_offset(haystack.as_bytes(), needle.as_bytes())?;
    haystack.get(pos..pos + needle.len()).map(ToOwned::to_owned)
}

fn find_case_insensitive_span(haystack: &str, needle: &str) -> Option<String> {
    if needle.is_empty() {
        return None;
    }
    if haystack.is_ascii() && needle.is_ascii() {
        let nb = needle.as_bytes();
        let pos = haystack
            .as_bytes()
            .windows(nb.len())
            .position(|w| w.eq_ignore_ascii_case(nb))?;
        return haystack.get(pos..pos + nb.len()).map(ToOwned::to_owned);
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
        "id_ed25519" => (
            "WIRE-PATH-SSH-PRIVATE-KEY",
            "Never expose SSH private keys (`id_ed25519` / `id_rsa`); inspect public keys (`*.pub`) or SSH config aliases without reading private key material.",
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

    #[inline]
    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), GuardError> {
        let Some(raw) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        if parse_origin_value(raw).is_some_and(|parsed| {
            self.policy
                .allowed_origins
                .iter()
                .any(|entry| origin_matches_entry(&parsed, entry))
        }) {
            return Ok(());
        }
        Err(policy_denied_origin(raw))
    }
}

#[cold]
#[inline(never)]
fn policy_denied_origin(raw: &str) -> GuardError {
    GuardError::PolicyDenied(format!(
        "disallowed Origin `{raw}` blocked by local MCP wire policy"
    ))
}

enum ParsedOrigin<'a> {
    Webview {
        scheme: &'a str,
        host: &'a str,
    },
    Network {
        scheme: &'a str,
        host: &'a str,
        is_ipv6: bool,
        port: Option<u16>,
    },
}

#[inline]
fn is_valid_origin_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline]
fn is_webview_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("vscode-webview") || scheme.eq_ignore_ascii_case("cursor")
}

#[inline]
fn is_valid_webview_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

#[inline]
fn is_valid_network_host(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    for &b in bytes {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'-' {
            prev_dot = false;
        } else {
            return false;
        }
    }
    true
}

#[inline]
fn parse_origin_port(raw_port: &str) -> Option<u16> {
    let bytes = raw_port.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    u16::try_from(acc).ok().filter(|&p| p >= 1)
}

#[inline]
fn parse_origin_value(raw: &str) -> Option<ParsedOrigin<'_>> {
    let (scheme, authority) = raw.split_once("://")?;
    if !is_valid_origin_scheme(scheme) {
        return None;
    }
    if is_webview_scheme(scheme) {
        if is_valid_webview_host(authority) {
            return Some(ParsedOrigin::Webview {
                scheme,
                host: authority,
            });
        }
        return None;
    }
    if authority.is_empty() {
        return None;
    }
    let (host, is_ipv6, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (inner_v6, rest) = after_open.split_once(']')?;
        if inner_v6.is_empty() || !inner_v6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        if rest.is_empty() {
            (inner_v6, true, None)
        } else {
            let raw_port = rest.strip_prefix(':')?;
            (inner_v6, true, Some(parse_origin_port(raw_port)?))
        }
    } else if let Some((h, raw_port)) = authority.split_once(':') {
        if !is_valid_network_host(h) {
            return None;
        }
        (h, false, Some(parse_origin_port(raw_port)?))
    } else {
        if !is_valid_network_host(authority) {
            return None;
        }
        (authority, false, None)
    };
    Some(ParsedOrigin::Network {
        scheme,
        host,
        is_ipv6,
        port,
    })
}

#[inline]
fn origin_matches_entry(origin: &ParsedOrigin<'_>, entry_raw: &str) -> bool {
    let Some((entry_scheme, entry_auth)) = entry_raw.trim().split_once("://") else {
        return false;
    };
    match origin {
        ParsedOrigin::Webview { scheme, host } => {
            scheme.eq_ignore_ascii_case(entry_scheme)
                && (entry_auth.is_empty() || host.eq_ignore_ascii_case(entry_auth))
        }
        ParsedOrigin::Network {
            scheme,
            host,
            is_ipv6,
            port,
        } => {
            if !scheme.eq_ignore_ascii_case(entry_scheme) {
                return false;
            }
            if *is_ipv6 {
                let Some(after_open) = entry_auth.strip_prefix('[') else {
                    return false;
                };
                let Some((entry_inner, entry_rest)) = after_open.split_once(']') else {
                    return false;
                };
                if !host.eq_ignore_ascii_case(entry_inner) {
                    return false;
                }
                if entry_rest.is_empty() {
                    true
                } else if let Some(raw_port) = entry_rest.strip_prefix(':') {
                    parse_origin_port(raw_port).is_some_and(|exp| *port == Some(exp))
                } else {
                    false
                }
            } else if let Some((eh, ep)) = entry_auth.split_once(':') {
                host.eq_ignore_ascii_case(eh)
                    && parse_origin_port(ep).is_some_and(|exp| *port == Some(exp))
            } else {
                host.eq_ignore_ascii_case(entry_auth)
            }
        }
    }
}

impl LocalWireGuard {
    /// Runs public wire checks and records monotonic UTC usage telemetry (unlimited free local calls).
    pub fn evaluate_local_wire(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        args_json: &Value,
        enforce_free_cap: bool,
    ) -> Result<(), GuardError> {
        self.evaluate_wire_value(now_ms, tool_name, args_json, enforce_free_cap)
    }

    /// Evaluates an untrusted hook `tool_input` value across all nested keys and string leaves.
    pub fn evaluate_hook_tool_input(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        tool_input: &Value,
    ) -> Result<(), GuardError> {
        self.evaluate_wire_value(now_ms, tool_name, tool_input, false)
    }

    fn evaluate_wire_head(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        enforce_free_cap: bool,
    ) -> Result<(bool, bool), GuardError> {
        let tool_lower = to_ascii_lower_cow(tool_name);
        let has_monaa_or_internal = check_self_protect_identifiers(tool_lower.as_ref())?;
        let has_re_tool = contains_re_tool_token(tool_lower.as_ref());
        if has_re_tool && has_monaa_or_internal {
            return Err(GuardError::PolicyDenied(
                "SelfProtectionBlock: binary disassembly/MITM tool targeting MONAA asset is prohibited".to_string(),
            ));
        }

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

        self.check_patterns_only_lexical(tool_name, false)?;
        if looks_like_path_shape(tool_name) {
            check_path_candidates_self_protection(tool_name)?;
            self.check_secret_paths_symlink_tier2(tool_name)?;
        }
        Ok((has_re_tool, has_monaa_or_internal))
    }

    fn evaluate_wire_value(
        &mut self,
        now_ms: u64,
        tool_name: &str,
        payload_json: &Value,
        enforce_free_cap: bool,
    ) -> Result<(), GuardError> {
        let (mut has_re_tool, mut has_monaa_or_internal) =
            self.evaluate_wire_head(now_ms, tool_name, enforce_free_cap)?;
        self.scan_json_leaves_with_signals(
            payload_json,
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
        let check_res = (|| -> Result<(), GuardError> {
            let (mut has_re_tool, mut has_monaa_or_internal) =
                self.evaluate_wire_head(now_ms, tool_name, false)?;
            let mut scanned_bytes: usize = 0;
            for candidate in [command, path].into_iter().flatten() {
                self.scan_string_with_signals(
                    candidate,
                    false,
                    false,
                    &mut scanned_bytes,
                    &mut has_re_tool,
                    &mut has_monaa_or_internal,
                )?;
            }
            if has_re_tool && has_monaa_or_internal {
                return Err(GuardError::PolicyDenied(
                    "SelfProtectionBlock: binary disassembly/MITM tool targeting MONAA asset is prohibited".to_string(),
                ));
            }
            for candidate in [command, path].into_iter().flatten() {
                check_path_candidates_self_protection(candidate)?;
                self.check_secret_paths_symlink_tier2(candidate)?;
            }
            Ok(())
        })();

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
        let cand_slots = [
            command.filter(|s| !s.is_empty()),
            path.filter(|s| !s.is_empty()),
            (!tool_name.is_empty()).then_some(tool_name),
        ];
        let first_cand = cand_slots.into_iter().flatten().next();

        // 1. Self-protection identifiers, symlinks, or RE tools targeting MONAA assets.
        if reason.contains("SelfProtectionBlock") {
            for raw in cand_slots.into_iter().flatten() {
                let lower = to_ascii_lower_cow(raw);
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
                let span = first_cand.unwrap_or("symlink").to_string();
                return (
                    "WIRE-SELF-PROTECT-SYMLINK".to_string(),
                    span,
                    "Resolve workspace symlinks and path traversals so targets stay strictly inside authorized project directories.".to_string(),
                );
            }
            return (
                "WIRE-SELF-PROTECT-POLICY".to_string(),
                first_cand.unwrap_or("monaa").to_string(),
                "Operate strictly inside authorized non-MONAA workspace paths and approved MCP tool interfaces.".to_string(),
            );
        }

        // Fast exact-pattern extract from `"blocked sensitive secret path pattern `{pat}`"` without scanning unrelated rules.
        if let Some(after) = reason
            .split_once("blocked sensitive secret path pattern `")
            .map(|(_, rest)| rest)
        {
            if let Some((matched_pat, _)) = after.split_once('`') {
                let (rule_id, remediation) = classify_path_rule(matched_pat);
                let span = cand_slots
                    .into_iter()
                    .flatten()
                    .find_map(|raw| find_case_insensitive_span(raw, matched_pat))
                    .unwrap_or_else(|| matched_pat.to_string());
                return (rule_id.to_string(), span, remediation.to_string());
            }
        }

        // 2. Blocked command patterns (checked across `tool_name`, `command`, `path`, and normalized reason).
        for pat in &self.policy.blocked_command_patterns {
            if pat.is_empty() {
                continue;
            }
            for raw in cand_slots.into_iter().flatten() {
                if let Some(span) = find_command_pattern_span(raw, pat) {
                    let (rule_id, remediation) = classify_command_rule(pat);
                    return (rule_id.to_string(), span, remediation.to_string());
                }
            }
            if reason.contains(pat.as_str()) {
                let (rule_id, remediation) = classify_command_rule(pat);
                let span = first_cand.unwrap_or(pat.as_str()).to_string();
                return (rule_id.to_string(), span, remediation.to_string());
            }
        }

        // 3. Blocked secret path patterns.
        for pat in &self.policy.blocked_path_patterns {
            if pat.is_empty() {
                continue;
            }
            for raw in cand_slots.into_iter().flatten() {
                if let Some(span) = find_case_insensitive_span(raw, pat) {
                    let (rule_id, remediation) = classify_path_rule(pat);
                    return (rule_id.to_string(), span, remediation.to_string());
                }
                if path_candidate_matches_pattern(raw, pat) {
                    let (rule_id, remediation) = classify_path_rule(pat);
                    return (rule_id.to_string(), pat.clone(), remediation.to_string());
                }
            }
        }

        (
            "WIRE-POLICY-DENIED".to_string(),
            first_cand.unwrap_or("").to_string(),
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
                    if depth == 0 && k == "arguments" {
                        continue;
                    }
                    check_self_protection_text(k)?;
                    if depth == 0 && k == "_meta" {
                        self.scan_params_meta_self_protection(val, depth.saturating_add(1))?;
                    } else {
                        self.scan_params_self_protection(val, depth.saturating_add(1))?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn scan_params_meta_self_protection(
        &self,
        meta: &Value,
        depth: usize,
    ) -> Result<(), GuardError> {
        if depth > 16 {
            return Err(GuardError::PolicyDenied(
                "parameter nesting depth exceeded".to_string(),
            ));
        }
        match meta {
            Value::Object(map) => {
                for (k, val) in map {
                    if depth == 1
                        && matches!(
                            k.as_str(),
                            "origin" | "mcp_method" | "mcp_name" | "traceparent"
                        )
                        && val.is_string()
                    {
                        continue;
                    }
                    check_self_protection_text(k)?;
                    self.scan_params_self_protection(val, depth.saturating_add(1))?;
                }
                Ok(())
            }
            _ => self.scan_params_self_protection(meta, depth),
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

    fn scan_string_with_signals(
        &self,
        raw: &str,
        skip_path_patterns: bool,
        run_syscall_checks: bool,
        scanned_bytes: &mut usize,
        has_re_tool: &mut bool,
        has_monaa_or_internal: &mut bool,
    ) -> Result<(), GuardError> {
        *scanned_bytes = scanned_bytes.saturating_add(raw.len());
        if *scanned_bytes > MAX_WIRE_SCAN_STRING_BYTES {
            return Err(GuardError::PolicyDenied(format!(
                "argument scanned string budget exceeded (>{MAX_WIRE_SCAN_STRING_BYTES} bytes)"
            )));
        }
        let lower = to_ascii_lower_cow(raw);

        // Phase 1 (0 disk syscalls): lexical self-protection IDs, commands, and secret path basenames.
        if check_self_protect_identifiers(lower.as_ref())? {
            *has_monaa_or_internal = true;
        }
        if contains_re_tool_token(lower.as_ref()) {
            *has_re_tool = true;
        }
        if *has_re_tool && *has_monaa_or_internal {
            return Err(GuardError::PolicyDenied(
                "SelfProtectionBlock: reverse-engineering or MITM tool targeting MONAA asset is prohibited"
                    .to_string(),
            ));
        }
        self.check_patterns_only_lexical(raw, skip_path_patterns)?;

        // Phase 2 (disk syscalls on non-rejected paths only): symlink & traversal canonicalization.
        if run_syscall_checks {
            check_path_candidates_self_protection(raw)?;
            if !skip_path_patterns {
                self.check_secret_paths_symlink_tier2(raw)?;
            }
        }
        Ok(())
    }

    fn scan_json_leaves_with_signals(
        &self,
        root: &Value,
        has_re_tool: &mut bool,
        has_monaa_or_internal: &mut bool,
    ) -> Result<(), GuardError> {
        let mut stack: Vec<(&Value, usize, LeafClass)> = vec![(root, 0, LeafClass::Default)];
        let mut visited_nodes: usize = 0;
        let mut scanned_bytes: usize = 0;

        while let Some((value, depth, leaf_class)) = stack.pop() {
            if depth > MAX_WIRE_SCAN_DEPTH {
                return Err(GuardError::PolicyDenied(
                    "argument nesting depth exceeded".to_string(),
                ));
            }
            visited_nodes = visited_nodes.saturating_add(1);
            if visited_nodes > MAX_WIRE_SCAN_NODES {
                return Err(GuardError::PolicyDenied(format!(
                    "argument JSON node limit exceeded (>{MAX_WIRE_SCAN_NODES} nodes)"
                )));
            }
            match value {
                Value::String(s) => {
                    let skip_path_patterns = leaf_class == LeafClass::FileContent;
                    self.scan_string_with_signals(
                        s,
                        skip_path_patterns,
                        true,
                        &mut scanned_bytes,
                        has_re_tool,
                        has_monaa_or_internal,
                    )?;
                }
                Value::Array(items) => {
                    for item in items.iter().rev() {
                        stack.push((item, depth.saturating_add(1), leaf_class));
                    }
                }
                Value::Object(map) => {
                    for (k, val) in map {
                        self.scan_string_with_signals(
                            k,
                            false,
                            looks_like_path_shape(k),
                            &mut scanned_bytes,
                            has_re_tool,
                            has_monaa_or_internal,
                        )?;
                        let child_class = if is_file_path_key(k) {
                            LeafClass::FilePath
                        } else if is_file_content_key(k) {
                            LeafClass::FileContent
                        } else {
                            leaf_class
                        };
                        stack.push((val, depth.saturating_add(1), child_class));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_patterns_only_lexical(
        &self,
        raw: &str,
        skip_path_patterns: bool,
    ) -> Result<(), GuardError> {
        self.inspect_shell_commands(raw)?;
        if !skip_path_patterns {
            self.check_secret_paths_lexical_tier1(raw)?;
        }
        Ok(())
    }

    fn inspect_shell_commands(&self, raw: &str) -> Result<(), GuardError> {
        let has_custom = self
            .policy
            .blocked_command_patterns
            .iter()
            .any(|p| !p.is_empty() && !is_default_command_pattern_ci(p));

        // Fast zero-allocation path for plain single-segment strings with no shell metacharacters.
        if !has_custom
            && !raw.bytes().any(|b| {
                matches!(
                    b,
                    b'|' | b';' | b'&' | b'\'' | b'"' | b'\\' | b'<' | b'>' | b'$' | b'=' | b'\n'
                )
            })
        {
            if let Some(first) = raw.split_ascii_whitespace().next() {
                let tail = first.rsplit('/').next().unwrap_or(first);
                if tail.eq_ignore_ascii_case("mkfs")
                    || (tail.len() > 5 && tail.as_bytes()[..5].eq_ignore_ascii_case(b"mkfs."))
                {
                    return Err(GuardError::PolicyDenied(
                        "blocked dangerous command pattern `mkfs`".to_string(),
                    ));
                }
                if tail.eq_ignore_ascii_case("sudo") || tail.eq_ignore_ascii_case("doas") {
                    return Err(GuardError::PolicyDenied(
                        "blocked dangerous command pattern `sudo `".to_string(),
                    ));
                }
                if is_monitored_shell_bin_ci(tail) {
                    return self.inspect_shell_command_str(raw.trim(), &[], 0);
                }
            }
            return Ok(());
        }

        let custom_cmds: Vec<&str> = if has_custom {
            self.policy
                .blocked_command_patterns
                .iter()
                .map(String::as_str)
                .filter(|p| !p.is_empty() && !is_default_command_pattern_ci(p))
                .collect()
        } else {
            Vec::new()
        };

        // Check multi-line strings line by line cleanly (handles Content leaves and multi-line scripts).
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.inspect_shell_command_str(trimmed, &custom_cmds, 0)?;
        }
        Ok(())
    }

    fn inspect_shell_command_str(
        &self,
        raw: &str,
        custom_cmds: &[&str],
        depth: usize,
    ) -> Result<(), GuardError> {
        if depth > MAX_SHELL_WRAPPER_DEPTH {
            return Err(GuardError::PolicyDenied(format!(
                "blocked command wrapper nesting exceeding depth {MAX_SHELL_WRAPPER_DEPTH}"
            )));
        }

        if !custom_cmds.is_empty() {
            let collapsed_lower = collapse_ws_lower(raw);
            for pat in custom_cmds {
                let pat_norm = collapse_ws_lower(pat);
                if !pat_norm.is_empty() && collapsed_lower.contains(&pat_norm) {
                    return Err(GuardError::PolicyDenied(format!(
                        "blocked dangerous command pattern `{pat}`"
                    )));
                }
            }
        }

        let pipelines = split_shell_pipelines(raw)?;
        for pipeline in pipelines {
            let mut saw_decoder_stage = false;
            for seg in pipeline {
                let tokens = tokenize_shell_segment(&seg)?;
                if tokens.is_empty() {
                    continue;
                }
                if saw_decoder_stage && is_shell_or_interp_head(&tokens) {
                    return Err(GuardError::PolicyDenied(
                        "blocked encoded payload decoder piped into shell/interpreter".to_string(),
                    ));
                }
                if is_decoder_stage(&tokens) {
                    saw_decoder_stage = true;
                }
                self.inspect_command_tokens(&tokens, custom_cmds, depth)?;
            }
        }
        Ok(())
    }

    fn inspect_command_tokens(
        &self,
        tokens: &[ShellToken],
        custom_cmds: &[&str],
        depth: usize,
    ) -> Result<(), GuardError> {
        if depth > MAX_SHELL_WRAPPER_DEPTH {
            return Err(GuardError::PolicyDenied(format!(
                "blocked command wrapper nesting exceeding depth {MAX_SHELL_WRAPPER_DEPTH}"
            )));
        }
        let mut idx = 0usize;
        while idx < tokens.len() && !tokens[idx].had_quotes && is_env_assignment(&tokens[idx].text)
        {
            idx += 1;
        }
        if idx >= tokens.len() {
            return Ok(());
        }

        let bin = command_basename_lower(&tokens[idx].text);
        let args = &tokens[idx + 1..];

        match bin.as_str() {
            "rm" => {
                if has_rm_recursive_and_force(args) {
                    return Err(GuardError::PolicyDenied(
                        "blocked dangerous command pattern `rm -rf`".to_string(),
                    ));
                }
            }
            "dd" => {
                if args
                    .iter()
                    .any(|a| a.text.to_ascii_lowercase().starts_with("if="))
                {
                    return Err(GuardError::PolicyDenied(
                        "blocked dangerous command pattern `dd if=`".to_string(),
                    ));
                }
            }
            b if b == "mkfs" || b.starts_with("mkfs.") => {
                return Err(GuardError::PolicyDenied(
                    "blocked dangerous command pattern `mkfs`".to_string(),
                ));
            }
            "sudo" | "doas" => {
                return Err(GuardError::PolicyDenied(
                    "blocked dangerous command pattern `sudo `".to_string(),
                ));
            }
            "find" => {
                if args.iter().any(|a| a.text == "-delete") {
                    return Err(GuardError::PolicyDenied(
                        "blocked dangerous command pattern `find -delete`".to_string(),
                    ));
                }
                let mut i = 0usize;
                while i < args.len() {
                    if matches!(
                        args[i].text.as_str(),
                        "-exec" | "-execdir" | "-ok" | "-okdir"
                    ) {
                        let start = i + 1;
                        let mut end = start;
                        while end < args.len() && args[end].text != ";" && args[end].text != "+" {
                            end += 1;
                        }
                        if start < end {
                            self.inspect_command_tokens(&args[start..end], custom_cmds, depth + 1)?;
                        }
                        i = end;
                    }
                    i += 1;
                }
            }
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" => {
                let mut i = 0usize;
                while i < args.len() {
                    let flag = args[i].text.as_str();
                    let is_c_flag = flag == "-c"
                        || (flag.starts_with('-')
                            && !flag.starts_with("--")
                            && flag[1..].contains('c'));
                    if is_c_flag {
                        if let Some(script_tok) = args.get(i + 1) {
                            self.inspect_shell_command_str(
                                &script_tok.text,
                                custom_cmds,
                                depth + 1,
                            )?;
                            self.check_secret_paths_two_tier(&script_tok.text)?;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            "eval" => {
                if !args.is_empty() {
                    let joined: Vec<&str> = args.iter().map(|t| t.raw_unquoted.as_str()).collect();
                    let script = joined.join(" ");
                    self.inspect_shell_command_str(&script, custom_cmds, depth + 1)?;
                    self.check_secret_paths_two_tier(&script)?;
                }
            }
            "env" => {
                let mut i = 0usize;
                while i < args.len() {
                    let s = args[i].text.as_str();
                    if s == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(s, "-u" | "--unset" | "-C" | "--chdir") {
                        i += 2;
                        continue;
                    }
                    if s == "-S" {
                        if let Some(sub) = args.get(i + 1) {
                            self.inspect_shell_command_str(&sub.text, custom_cmds, depth + 1)?;
                        }
                        i += 2;
                        continue;
                    }
                    if s.starts_with('-') || (!args[i].had_quotes && is_env_assignment(s)) {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if i < args.len() {
                    self.inspect_command_tokens(&args[i..], custom_cmds, depth + 1)?;
                }
            }
            "xargs" => {
                let mut i = 0usize;
                while i < args.len() {
                    let s = args[i].text.as_str();
                    if s == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(
                        s,
                        "-I" | "-J"
                            | "-L"
                            | "-l"
                            | "-n"
                            | "-P"
                            | "-s"
                            | "-d"
                            | "-a"
                            | "-E"
                            | "-R"
                            | "-S"
                    ) {
                        i += 2;
                        continue;
                    }
                    if s.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if i < args.len() {
                    self.inspect_command_tokens(&args[i..], custom_cmds, depth + 1)?;
                }
            }
            "nice" => {
                let mut i = 0usize;
                while i < args.len() {
                    let s = args[i].text.as_str();
                    if s == "--" {
                        i += 1;
                        break;
                    }
                    if s == "-n" || s == "--adjustment" {
                        i += 2;
                        continue;
                    }
                    if s.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
                if i < args.len() {
                    self.inspect_command_tokens(&args[i..], custom_cmds, depth + 1)?;
                }
            }
            "timeout" => {
                let mut i = 0usize;
                while i < args.len() {
                    let s = args[i].text.as_str();
                    if s == "--" {
                        i += 1;
                        break;
                    }
                    if matches!(s, "-s" | "--signal" | "-k" | "--kill-after") {
                        i += 2;
                        continue;
                    }
                    if s.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    break;
                }
                // Skip duration operand cleanly.
                if i < args.len() {
                    i += 1;
                }
                if i < args.len() {
                    self.inspect_command_tokens(&args[i..], custom_cmds, depth + 1)?;
                }
            }
            _ => {}
        }

        // Unwrap inline `$(...)` command substitutions inside unquoted command tokens cleanly.
        for tok in tokens {
            if !tok.had_quotes {
                if let Some(sub) = extract_command_substitution(&tok.raw_unquoted) {
                    self.inspect_shell_command_str(sub, custom_cmds, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    fn check_secret_paths_lexical_tier1(&self, raw: &str) -> Result<(), GuardError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        for_each_path_candidate(trimmed, |cand| self.tier1_check_path_string(cand))
    }

    fn check_secret_paths_symlink_tier2(&self, raw: &str) -> Result<(), GuardError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        for_each_path_candidate(trimmed, |cand| self.tier2_check_symlink_candidate(cand))
    }

    fn check_secret_paths_two_tier(&self, raw: &str) -> Result<(), GuardError> {
        self.check_secret_paths_lexical_tier1(raw)?;
        self.check_secret_paths_symlink_tier2(raw)
    }

    fn tier1_check_path_string(&self, candidate: &str) -> Result<(), GuardError> {
        let norm_cow = normalize_lexical_cow(candidate);
        let norm_lower_cow = to_ascii_lower_cow(norm_cow.as_ref());
        let anchor_rest = split_anchor_remainder(norm_lower_cow.as_ref());
        for pat in &self.policy.blocked_path_patterns {
            if !pat.is_empty() {
                let pat_lower = to_ascii_lower_cow(pat);
                if normalized_path_matches_pattern(
                    norm_lower_cow.as_ref(),
                    anchor_rest,
                    pat_lower.as_ref(),
                ) {
                    return Err(GuardError::PolicyDenied(format!(
                        "blocked sensitive secret path pattern `{pat}`"
                    )));
                }
            }
        }
        Ok(())
    }

    fn tier2_check_symlink_candidate(&self, candidate: &str) -> Result<(), GuardError> {
        if candidate.is_empty()
            || candidate.contains(char::is_whitespace)
            || looks_like_http_url(candidate)
        {
            return Ok(());
        }
        let Ok(first_meta) = fs::symlink_metadata(candidate) else {
            return Ok(());
        };

        let mut current = PathBuf::from(candidate);
        if !first_meta.file_type().is_symlink() {
            // Only canonicalize non-symlink leaves when an ancestor segment is itself a symlink.
            if candidate.contains('/') || candidate.contains('\\') {
                let any_parent_sym = Path::new(candidate).ancestors().skip(1).any(|anc| {
                    let s = anc.as_os_str();
                    !s.is_empty()
                        && s != "/"
                        && fs::symlink_metadata(anc).is_ok_and(|m| m.file_type().is_symlink())
                });
                if any_parent_sym {
                    if let Ok(canon) = fs::canonicalize(&current) {
                        let canon_str = canon.to_string_lossy();
                        self.tier1_check_path_string(&canon_str)?;
                    }
                }
            }
            return Ok(());
        }

        for hop in 0..=MAX_SYMLINK_HOPS {
            let meta = match fs::symlink_metadata(&current) {
                Ok(m) => m,
                Err(_) => break,
            };
            if !meta.file_type().is_symlink() {
                let target_str = current.to_string_lossy();
                self.tier1_check_path_string(&target_str)?;
                if let Ok(canon) = fs::canonicalize(&current) {
                    let canon_str = canon.to_string_lossy();
                    self.tier1_check_path_string(&canon_str)?;
                }
                return Ok(());
            }
            if hop == MAX_SYMLINK_HOPS {
                return Err(GuardError::PolicyDenied(format!(
                    "blocked symlink resolution exceeding max {MAX_SYMLINK_HOPS} hops for `{candidate}`"
                )));
            }
            let link_target = match fs::read_link(&current) {
                Ok(t) => t,
                Err(_) => {
                    return Err(GuardError::PolicyDenied(format!(
                        "blocked unreadable symlink `{candidate}`"
                    )));
                }
            };
            let next_path = if link_target.is_relative() {
                current
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join(&link_target)
            } else {
                link_target
            };
            let next_norm = normalize_lexical_path_for_secrets(&next_path.to_string_lossy());
            self.tier1_check_path_string(&next_norm)?;
            current = PathBuf::from(next_norm);
        }
        Ok(())
    }
}

fn is_default_command_pattern_ci(pat: &str) -> bool {
    pat.eq_ignore_ascii_case("rm -rf")
        || pat.eq_ignore_ascii_case("rm -fr")
        || pat.eq_ignore_ascii_case("sudo ")
        || pat.eq_ignore_ascii_case("mkfs")
        || pat.eq_ignore_ascii_case("dd if=")
}

fn is_monitored_shell_bin_ci(tail: &str) -> bool {
    tail.eq_ignore_ascii_case("rm")
        || tail.eq_ignore_ascii_case("dd")
        || tail.eq_ignore_ascii_case("find")
        || tail.eq_ignore_ascii_case("sh")
        || tail.eq_ignore_ascii_case("bash")
        || tail.eq_ignore_ascii_case("zsh")
        || tail.eq_ignore_ascii_case("dash")
        || tail.eq_ignore_ascii_case("ksh")
        || tail.eq_ignore_ascii_case("ash")
        || tail.eq_ignore_ascii_case("eval")
        || tail.eq_ignore_ascii_case("env")
        || tail.eq_ignore_ascii_case("xargs")
        || tail.eq_ignore_ascii_case("nice")
        || tail.eq_ignore_ascii_case("timeout")
}

fn to_ascii_lower_cow(s: &str) -> std::borrow::Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(s.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn looks_already_lexically_clean(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && !trimmed.contains('\\')
        && !trimmed.contains("//")
        && !trimmed.starts_with("./")
        && !trimmed.ends_with("/.")
        && !trimmed.contains("/./")
        && !trimmed.contains("..")
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.ends_with('/')
}

fn normalize_lexical_cow(raw: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = raw.trim().trim_matches(['"', '\'', '`']);
    if looks_already_lexically_clean(trimmed) {
        std::borrow::Cow::Borrowed(trimmed)
    } else {
        std::borrow::Cow::Owned(normalize_lexical_path_for_secrets(trimmed))
    }
}

fn looks_like_path_shape(raw: &str) -> bool {
    if raw.is_empty() || raw.contains(char::is_whitespace) || looks_like_http_url(raw) {
        return false;
    }
    if raw.contains('/') || raw.contains('\\') || raw.starts_with('.') {
        return true;
    }
    let bytes = raw.as_bytes();
    // Windows drive (`C:...`) or filename with extension (`foo.txt`)
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (raw.contains('.') && !raw.starts_with("http"))
}

fn normalize_lexical_path_for_secrets(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(['"', '\'', '`']);
    let replaced = trimmed.replace('\\', "/");
    let rooted = replaced.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let keep_anchor = segs.len() == 1
                    && segs
                        .first()
                        .is_some_and(|first| *first == "~" || first.starts_with('$'));
                if !keep_anchor {
                    if segs.last().is_some_and(|prev| *prev != "..") {
                        segs.pop();
                    } else if !rooted {
                        segs.push("..");
                    }
                }
            }
            other => segs.push(other),
        }
    }
    if rooted {
        format!("/{}", segs.join("/"))
    } else {
        segs.join("/")
    }
}

fn for_each_path_candidate<F>(trimmed: &str, mut f: F) -> Result<(), GuardError>
where
    F: FnMut(&str) -> Result<(), GuardError>,
{
    f(trimmed)?;
    if trimmed.contains(char::is_whitespace) {
        for tok in trimmed
            .split(|c: char| {
                c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')' | ',')
            })
            .filter(|s| !s.is_empty())
        {
            let unquoted = tok.trim_matches(['"', '\'', '`']);
            if !unquoted.is_empty() {
                f(unquoted)?;
            }
        }
    }
    Ok(())
}

fn env_segment_matches(seg_lower: &str) -> bool {
    if matches!(seg_lower, ".env.example" | ".env.sample" | ".env.template") {
        return false;
    }
    let bytes = seg_lower.as_bytes();
    let mut idx = 0usize;
    while idx + 4 <= bytes.len() {
        if &bytes[idx..idx + 4] == b".env" {
            let after = bytes.get(idx + 4).copied();
            if matches!(after, None | Some(b'.' | b'-' | b'_' | b'0'..=b'9'))
                || bytes[idx + 4..] == *b"rc"
            {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn pem_segment_matches(seg_lower: &str) -> bool {
    let bytes = seg_lower.as_bytes();
    let mut idx = 0usize;
    while idx + 4 <= bytes.len() {
        if &bytes[idx..idx + 4] == b".pem" {
            let after = bytes.get(idx + 4).copied();
            if matches!(after, None | Some(b'.' | b'-' | b'_')) {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn segment_subpath_matches(norm_lower: &str, pat_lower: &str) -> bool {
    let norm_pat = normalize_lexical_cow(pat_lower);
    let pat = norm_pat.as_ref();
    if pat.is_empty() {
        return false;
    }
    if pat == ".env" {
        return norm_lower.split('/').any(env_segment_matches);
    }
    if pat == ".pem" {
        return norm_lower.split('/').any(pem_segment_matches);
    }
    if pat == "id_rsa" {
        return norm_lower.split('/').any(|seg| seg.contains("id_rsa"));
    }
    if pat == "id_ed25519" {
        return norm_lower
            .split('/')
            .any(|seg| seg.contains("id_ed25519") && !seg.ends_with(".pub"));
    }
    if !pat.contains('/') {
        return norm_lower.split('/').any(|seg| {
            seg == pat
                || (seg.len() > pat.len()
                    && seg.starts_with(pat)
                    && seg.as_bytes()[pat.len()] == b'.')
                || (pat.starts_with('.') && seg.ends_with(pat))
        });
    }
    let stripped_pat = pat.trim_start_matches('/');
    has_segment_subpath(norm_lower, stripped_pat)
}

fn has_segment_subpath(haystack: &str, sub: &str) -> bool {
    if haystack == sub {
        return true;
    }
    if haystack.len() <= sub.len() {
        return false;
    }
    for (idx, _) in haystack.match_indices(sub) {
        let left_ok = idx == 0 || haystack.as_bytes()[idx - 1] == b'/';
        let right_idx = idx + sub.len();
        let right_ok = right_idx == haystack.len() || haystack.as_bytes()[right_idx] == b'/';
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn split_anchor_remainder(norm_lower: &str) -> Option<&str> {
    let (first, rest) = norm_lower.split_once('/')?;
    if first == "~" || first.starts_with('$') {
        Some(rest)
    } else {
        None
    }
}

fn normalized_path_matches_pattern(
    norm_lower: &str,
    anchor_rest: Option<&str>,
    pat_lower: &str,
) -> bool {
    if segment_subpath_matches(norm_lower, pat_lower) {
        return true;
    }
    if let Some(rest) = anchor_rest {
        if segment_subpath_matches(rest, pat_lower)
            || (pat_lower.starts_with('/')
                && segment_subpath_matches(&format!("/{rest}"), pat_lower))
        {
            return true;
        }
    }
    false
}

fn path_candidate_matches_pattern(candidate: &str, pat: &str) -> bool {
    let norm_lower = normalize_lexical_path_for_secrets(candidate).to_ascii_lowercase();
    let anchor_rest = split_anchor_remainder(&norm_lower);
    let pat_lower = pat.to_ascii_lowercase();
    normalized_path_matches_pattern(&norm_lower, anchor_rest, &pat_lower)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeafClass {
    Default,
    FilePath,
    FileContent,
}

fn is_file_path_key(key: &str) -> bool {
    matches!(
        key,
        "file_path"
            | "path"
            | "notebook_path"
            | "file"
            | "files"
            | "paths"
            | "directory"
            | "filePath"
            | "target_file"
    )
}

fn is_file_content_key(key: &str) -> bool {
    matches!(
        key,
        "old_string" | "new_string" | "content" | "contents" | "body"
    )
}

struct ShellToken {
    raw_unquoted: String,
    text: String,
    had_quotes: bool,
}

fn collapse_ws_lower(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            prev_ws = false;
            out.push(ch.to_ascii_lowercase());
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn split_shell_pipelines(raw: &str) -> Result<Vec<Vec<String>>, GuardError> {
    let mut pipelines: Vec<Vec<String>> = Vec::new();
    let mut cur_pipe: Vec<String> = Vec::new();
    let mut cur_seg = String::new();
    let mut total_segs = 0usize;

    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    let push_seg =
        |pipe: &mut Vec<String>, seg: &mut String, count: &mut usize| -> Result<(), GuardError> {
            let trimmed = seg.trim();
            if !trimmed.is_empty() {
                *count += 1;
                if *count > MAX_SHELL_SEGMENTS {
                    return Err(GuardError::PolicyDenied(format!(
                        "command segment count exceeded limit ({MAX_SHELL_SEGMENTS})"
                    )));
                }
                pipe.push(trimmed.to_string());
            }
            seg.clear();
            Ok(())
        };

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            cur_seg.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            cur_seg.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if escaped {
            cur_seg.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                cur_seg.push(c);
            }
            '\'' => {
                // Treat apostrophe as quote only if a matching closing `'` exists ahead (avoids "it's" false positives).
                if chars[i + 1..].contains(&'\'') {
                    in_single = true;
                }
                cur_seg.push(c);
            }
            '"' => {
                if chars[i + 1..].contains(&'"') {
                    in_double = true;
                }
                cur_seg.push(c);
            }
            ';' | '\n' => {
                push_seg(&mut cur_pipe, &mut cur_seg, &mut total_segs)?;
                if !cur_pipe.is_empty() {
                    pipelines.push(std::mem::take(&mut cur_pipe));
                }
            }
            '|' => {
                push_seg(&mut cur_pipe, &mut cur_seg, &mut total_segs)?;
                if chars.get(i + 1) == Some(&'|') {
                    if !cur_pipe.is_empty() {
                        pipelines.push(std::mem::take(&mut cur_pipe));
                    }
                    i += 1;
                }
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    push_seg(&mut cur_pipe, &mut cur_seg, &mut total_segs)?;
                    if !cur_pipe.is_empty() {
                        pipelines.push(std::mem::take(&mut cur_pipe));
                    }
                    i += 1;
                } else {
                    cur_seg.push(c);
                }
            }
            _ => cur_seg.push(c),
        }
        i += 1;
    }

    push_seg(&mut cur_pipe, &mut cur_seg, &mut total_segs)?;
    if !cur_pipe.is_empty() {
        pipelines.push(cur_pipe);
    }
    Ok(pipelines)
}

fn tokenize_shell_segment(seg: &str) -> Result<Vec<ShellToken>, GuardError> {
    let mut tokens = Vec::new();
    let mut raw_buf = String::new();
    let mut text_buf = String::new();
    let mut had_quotes = false;
    let mut in_token = false;

    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    let flush_tok = |tokens: &mut Vec<ShellToken>,
                     raw_buf: &mut String,
                     text_buf: &mut String,
                     had_quotes: &mut bool,
                     in_token: &mut bool|
     -> Result<(), GuardError> {
        if *in_token {
            if tokens.len() >= MAX_SHELL_TOKENS {
                return Err(GuardError::PolicyDenied(format!(
                    "command token count exceeded limit ({MAX_SHELL_TOKENS})"
                )));
            }
            tokens.push(ShellToken {
                raw_unquoted: std::mem::take(raw_buf),
                text: std::mem::take(text_buf),
                had_quotes: *had_quotes,
            });
            *had_quotes = false;
            *in_token = false;
        }
        Ok(())
    };

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                raw_buf.push(c);
                text_buf.push(c);
            }
            i += 1;
            continue;
        }
        if in_double {
            if escaped {
                raw_buf.push(c);
                text_buf.push(c);
                escaped = false;
            } else if c == '\\' && matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`')) {
                raw_buf.push(c);
                escaped = true;
            } else if c == '"' {
                in_double = false;
            } else {
                raw_buf.push(c);
                text_buf.push(c);
            }
            i += 1;
            continue;
        }
        if escaped {
            raw_buf.push(c);
            text_buf.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' {
            in_token = true;
            raw_buf.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if c == '\'' && chars[i + 1..].contains(&'\'') {
            in_token = true;
            had_quotes = true;
            in_single = true;
            i += 1;
            continue;
        }
        if c == '"' && chars[i + 1..].contains(&'"') {
            in_token = true;
            had_quotes = true;
            in_double = true;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() || matches!(c, '<' | '>') {
            flush_tok(
                &mut tokens,
                &mut raw_buf,
                &mut text_buf,
                &mut had_quotes,
                &mut in_token,
            )?;
            i += 1;
            continue;
        }
        in_token = true;
        raw_buf.push(c);
        text_buf.push(c);
        i += 1;
    }

    flush_tok(
        &mut tokens,
        &mut raw_buf,
        &mut text_buf,
        &mut had_quotes,
        &mut in_token,
    )?;
    Ok(tokens)
}

fn command_basename_lower(raw_bin: &str) -> String {
    let norm = raw_bin.replace('\\', "/");
    norm.rsplit('/')
        .next()
        .unwrap_or(raw_bin)
        .to_ascii_lowercase()
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn has_rm_recursive_and_force(args: &[ShellToken]) -> bool {
    let mut has_r = false;
    let mut has_f = false;
    for arg in args {
        let s = arg.text.as_str();
        if s == "--" {
            break;
        }
        if s == "--recursive" {
            has_r = true;
            continue;
        }
        if s == "--force" {
            has_f = true;
            continue;
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
            for b in s[1..].bytes() {
                if matches!(b, b'r' | b'R') {
                    has_r = true;
                } else if b == b'f' {
                    has_f = true;
                }
            }
        }
    }
    has_r && has_f
}

fn is_decoder_stage(tokens: &[ShellToken]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    let bin = command_basename_lower(&first.text);
    let args = &tokens[1..];
    match bin.as_str() {
        "base64" => args
            .iter()
            .any(|a| matches!(a.text.as_str(), "-d" | "-D" | "--decode")),
        "xxd" => args.iter().any(|a| a.text == "-r"),
        "openssl" => args.iter().any(|a| a.text == "enc") && args.iter().any(|a| a.text == "-d"),
        "uudecode" => true,
        _ => false,
    }
}

fn is_shell_or_interp_head(tokens: &[ShellToken]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    matches!(
        command_basename_lower(&first.text).as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "eval"
            | "source"
            | "."
            | "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
    )
}

fn extract_command_substitution(raw: &str) -> Option<&str> {
    let start = raw.find("$(")?;
    let rest = &raw[start + 2..];
    let end = rest.rfind(')')?;
    Some(&rest[..end])
}

fn find_cmd_pattern_offset(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| {
        w.iter().zip(needle.iter()).all(|(&h, &n)| {
            if n == b' ' {
                h == b' ' || h == b'\t'
            } else {
                h.eq_ignore_ascii_case(&n)
            }
        })
    })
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

fn check_self_protect_identifiers(lower: &str) -> Result<bool, GuardError> {
    for ident in SELF_PROTECTED_IDENTIFIERS {
        if lower.contains(ident) {
            return Err(GuardError::PolicyDenied(format!(
                "SelfProtectionBlock: targeting protected MONAA asset `{ident}` is prohibited"
            )));
        }
    }
    Ok(lower.contains("monaa")
        || lower.contains("monaa-guard")
        || lower.contains("monaa.tech")
        || lower.contains("monaa.dev"))
}

fn self_protect_check_raw(lower: &str, raw: &str, _is_tool_name: bool) -> Result<bool, GuardError> {
    let mentions_monaa = check_self_protect_identifiers(lower)?;

    // Resolve symlink / traversal paths targeting monaa* binaries or .monaa* state files.
    check_path_candidates_self_protection(raw)?;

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
