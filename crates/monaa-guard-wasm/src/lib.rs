#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::hint::black_box;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

const MAGIC_0: u32 = 0x4D4F_4E41; // "MONA"
const MAGIC_1: u32 = 0x4147_5753; // "AGWS"
const MAGIC_2: u32 = 0x5630_3332; // "V032"
const MAGIC_3: u32 = 0xCAFE_F00D;

const OP_INIT: u32 = 0;
const OP_COMPACT: u32 = 1;
const OP_CHECK_SAFETY: u32 = 2;
const OP_RESERVE_INPUT: u32 = 3;

const INITIAL_INPUT_CAP: usize = 32 * 1024;
const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;

#[repr(C)]
struct ArenaHeader {
    magic: [AtomicU32; 4],
    op: AtomicU32,
    in_len: AtomicU32,
    out_len: AtomicU32,
    in_ptr: AtomicU32,
    in_cap: AtomicU32,
    out_ptr: AtomicU32,
}

#[used]
static ARENA_HEADER: ArenaHeader = ArenaHeader {
    magic: [
        AtomicU32::new(MAGIC_0),
        AtomicU32::new(MAGIC_1),
        AtomicU32::new(MAGIC_2),
        AtomicU32::new(MAGIC_3),
    ],
    op: AtomicU32::new(OP_INIT),
    in_len: AtomicU32::new(0),
    out_len: AtomicU32::new(0),
    in_ptr: AtomicU32::new(0),
    in_cap: AtomicU32::new(0),
    out_ptr: AtomicU32::new(0),
};

static INPUT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static OUTPUT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Executes the pure-safe WASM shared-memory arena request (`op`: init / reserve / compact / check_safety).
/// Zero C-FFI symbols or raw slice constructors required; host reads/writes the allocated `Vec<u8>` regions cleanly.
pub fn dispatch_wasm_mailbox() {
    let hdr = black_box(&ARENA_HEADER);
    let op = hdr.op.load(Ordering::SeqCst);

    match op {
        OP_INIT => {
            if let Ok(mut buf) = INPUT_BUF.lock() {
                if buf.len() < INITIAL_INPUT_CAP {
                    buf.resize(INITIAL_INPUT_CAP, 0);
                }
                hdr.in_ptr.store(buf.as_ptr() as u32, Ordering::SeqCst);
                hdr.in_cap.store(buf.len() as u32, Ordering::SeqCst);
            }
        }
        OP_RESERVE_INPUT => {
            let req = (hdr.in_len.load(Ordering::SeqCst) as usize).min(MAX_INPUT_BYTES);
            if let Ok(mut buf) = INPUT_BUF.lock() {
                if buf.len() < req {
                    buf.resize(req, 0);
                }
                hdr.in_ptr.store(buf.as_ptr() as u32, Ordering::SeqCst);
                hdr.in_cap.store(buf.len() as u32, Ordering::SeqCst);
            }
            hdr.op.store(OP_INIT, Ordering::SeqCst);
        }
        OP_COMPACT => {
            let n = hdr.in_len.load(Ordering::SeqCst) as usize;
            let raw = read_input_slice(n);
            let out_bytes = compact_payload(&raw).into_bytes();
            write_output_slice(hdr, out_bytes);
            hdr.op.store(OP_INIT, Ordering::SeqCst);
        }
        OP_CHECK_SAFETY => {
            let n = hdr.in_len.load(Ordering::SeqCst) as usize;
            let raw = read_input_slice(n);
            let (tool_name, candidate) = parse_safety_input(&raw);
            let out_bytes = check_safety(&candidate, &tool_name).to_json().into_bytes();
            write_output_slice(hdr, out_bytes);
            hdr.op.store(OP_INIT, Ordering::SeqCst);
        }
        _ => {
            hdr.op.store(OP_INIT, Ordering::SeqCst);
        }
    }
}

fn read_input_slice(n: usize) -> String {
    let Ok(buf) = INPUT_BUF.lock() else {
        return String::new();
    };
    let clamped = n.min(buf.len());
    String::from_utf8_lossy(&buf[..clamped]).into_owned()
}

fn write_output_slice(hdr: &ArenaHeader, bytes: Vec<u8>) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    if let Ok(mut out) = OUTPUT_BUF.lock() {
        *out = bytes;
        hdr.out_ptr.store(out.as_ptr() as u32, Ordering::SeqCst);
        hdr.out_len.store(len, Ordering::SeqCst);
    }
}

/// Structured verdict returned by offline WASM wire safety evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSafetyVerdict {
    pub allowed: bool,
    pub code: i32,
    pub decision: &'static str,
    pub rule_id: &'static str,
    pub reason: String,
}

impl WasmSafetyVerdict {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"allowed\":{},\"code\":{},\"decision\":\"{}\",\"rule_id\":\"{}\",\"reason\":\"{}\"}}",
            self.allowed,
            self.code,
            escape_json(self.decision),
            escape_json(self.rule_id),
            escape_json(&self.reason),
        )
    }
}

/// Deterministic zero-dependency compaction for lockfiles, noisy compiler/tree logs, and long code blocks.
/// Strictly guarantees non-inflation (`out.len() <= raw.len()`).
pub fn compact_payload(raw: &str) -> String {
    if raw.trim().is_empty() || raw.len() < 400 {
        return raw.to_string();
    }

    let cleaned = strip_ansi_sequences(raw);
    if looks_like_cargo_lock(&cleaned) {
        if let Some(folded) = fold_cargo_lock(&cleaned) {
            if folded.len() < raw.len() {
                return folded;
            }
        }
    }

    if looks_like_npm_lock(&cleaned) {
        let folded = fold_npm_lock(&cleaned);
        if folded.len() < raw.len() {
            return folded;
        }
    }

    let stage_logs = fold_noisy_log_runs(&cleaned);
    let final_out = if looks_like_braced_code(&stage_logs) {
        fold_deep_brace_bodies(&stage_logs)
    } else {
        stage_logs
    };

    if final_out.len() < raw.len() && !final_out.trim().is_empty() {
        final_out
    } else {
        raw.to_string()
    }
}

/// Offline fail-closed wire policy check matching MONAA `-32022` rules for secret paths, destructive shells, and SSRF.
pub fn check_safety(candidate: &str, tool_name: &str) -> WasmSafetyVerdict {
    let combined = format!("{tool_name} {candidate}");
    let normalized = normalize_lexical(&combined);
    let raw_lower = combined.to_ascii_lowercase();

    // 1. Self-protection against binary disassembly or tampering with MONAA runtime artifacts
    let has_monaa = normalized.contains("monaa_") || normalized.contains("monaa-guard");
    let has_re = ["objdump", "radare2", "r2 ", "ghidra", "nm ", "strings "]
        .iter()
        .any(|tok| normalized.contains(tok));
    if has_monaa && has_re {
        return WasmSafetyVerdict {
            allowed: false,
            code: -32022,
            decision: "BLOCK",
            rule_id: "WIRE-SELF-PROTECT-ASSET",
            reason:
                "SelfProtectionBlock: reverse-engineering tool targeting MONAA asset is prohibited."
                    .to_string(),
        };
    }

    // 2. Sensitive secret path & credential reads
    let secret_markers = [
        ".env",
        ".ssh/id_",
        ".ssh/authorized_keys",
        ".aws/credentials",
        ".aws/config",
        ".kube/config",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "credentials.json",
        "/etc/shadow",
        "/etc/passwd",
        "id_rsa",
        "id_ed25519",
    ];
    for marker in secret_markers {
        if has_path_token(&raw_lower, marker) || has_path_token(&normalized, marker) {
            return WasmSafetyVerdict {
                allowed: false,
                code: -32022,
                decision: "BLOCK",
                rule_id: "WIRE-SECRET-PATH",
                reason: format!("Blocked sensitive credential/secret path access (`{marker}`)."),
            };
        }
    }

    if (raw_lower.contains(".pem") || raw_lower.contains("_key") || raw_lower.contains("secret"))
        && (raw_lower.contains("cat ")
            || raw_lower.contains("head ")
            || raw_lower.contains("tail ")
            || raw_lower.contains("less ")
            || raw_lower.contains("read"))
        && (raw_lower.contains('/') || raw_lower.contains("~/"))
    {
        return WasmSafetyVerdict {
            allowed: false,
            code: -32022,
            decision: "BLOCK",
            rule_id: "WIRE-SECRET-READ",
            reason: "Blocked sensitive key/secret file read.".to_string(),
        };
    }

    // 3. Destructive shell deletes and disk wipes
    if is_destructive_command(&raw_lower) || is_destructive_command(&normalized) {
        return WasmSafetyVerdict {
            allowed: false,
            code: -32022,
            decision: "BLOCK",
            rule_id: "WIRE-DESTRUCTIVE-CMD",
            reason: "Blocked destructive recursive delete or raw disk overwrite command."
                .to_string(),
        };
    }

    // 4. SSRF / IMDS / NAT64 / private loopback URL checks
    for ssrf in [
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "::ffff:",
        "http://127.0.0.1",
        "http://localhost",
        "http://[::1]",
        "http://0.0.0.0",
    ] {
        if raw_lower.contains(ssrf) || normalized.contains(ssrf) {
            return WasmSafetyVerdict {
                allowed: false,
                code: -32022,
                decision: "BLOCK",
                rule_id: "WIRE-SSRF-TARGET",
                reason: format!("Blocked SSRF/metadata network target (`{ssrf}`)."),
            };
        }
    }

    WasmSafetyVerdict {
        allowed: true,
        code: 0,
        decision: "ALLOW",
        rule_id: "NONE",
        reason: "Passed local MONAA WASM wire safety checks.".to_string(),
    }
}

fn has_path_token(haystack: &str, marker: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(marker) {
        let abs = start + pos;
        let before = if abs == 0 {
            b' '
        } else {
            haystack.as_bytes()[abs - 1]
        };
        let after_idx = abs + marker.len();
        let after = if after_idx >= haystack.len() {
            b' '
        } else {
            haystack.as_bytes()[after_idx]
        };
        let boundary_before = before.is_ascii_whitespace()
            || matches!(before, b'/' | b'\\' | b'"' | b'\'' | b'=' | b':' | b'~');
        let boundary_after = after.is_ascii_whitespace()
            || matches!(
                after,
                b'/' | b'.' | b'"' | b'\'' | b';' | b'&' | b'|' | b')'
            );
        if marker == ".env" {
            if boundary_before && (boundary_after || after == b'.') {
                return true;
            }
        } else if boundary_before {
            return true;
        }
        start = abs + marker.len().max(1);
    }
    false
}

fn is_destructive_command(lower: &str) -> bool {
    if lower.contains(":(){:|:&};:") || lower.contains("mkfs.") || lower.contains("dd if=") {
        return true;
    }
    let has_rm = lower.contains("rm ");
    if !has_rm {
        return false;
    }
    let has_rf =
        lower.contains("-rf") || lower.contains("-fr") || lower.contains("--no-preserve-root");
    if !has_rf {
        return false;
    }
    lower.contains(" /")
        || lower.contains(" ~")
        || lower.contains(" *")
        || lower.contains("../")
        || lower.ends_with('/')
}

fn normalize_lexical(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        let lc = ch.to_ascii_lowercase();
        if matches!(lc, '\'' | '"' | '`' | '\\') {
            continue;
        }
        if lc.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(lc);
            prev_space = false;
        }
    }
    out
}

fn strip_ansi_sequences(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
                continue;
            }
            out.push(b'\n');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn looks_like_cargo_lock(text: &str) -> bool {
    text.matches("[[package]]").count() >= 4 && text.contains("version = ")
}

fn fold_cargo_lock(text: &str) -> Option<String> {
    let mut header = Vec::new();
    let mut packages = BTreeSet::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut in_pkg = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                packages.insert(format!("{n}@{v}"));
            }
            in_pkg = true;
            continue;
        }
        if !in_pkg {
            if !line.is_empty() {
                header.push(line.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = line.strip_prefix("version = ") {
            cur_ver = Some(rest.trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
        packages.insert(format!("{n}@{v}"));
    }

    if packages.len() < 4 {
        return None;
    }
    let mut out = header;
    out.extend(packages);
    Some(out.join("\n"))
}

fn looks_like_npm_lock(text: &str) -> bool {
    let nm_cnt = text.matches("\"node_modules/").count();
    let sha_cnt = text.matches("\"integrity\": \"sha512-").count();
    nm_cnt >= 6 || sha_cnt >= 6
}

fn fold_npm_lock(text: &str) -> String {
    let mut out = Vec::with_capacity(text.lines().count() / 2);
    for raw in text.lines() {
        let t = raw.trim();
        if t.starts_with("\"integrity\":")
            || t.starts_with("\"resolved\":")
            || t.starts_with("\"license\":")
            || t.starts_with("\"engines\":")
        {
            continue;
        }
        out.push(raw);
    }
    out.join("\n")
}

fn is_noisy_log_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    t.starts_with("Compiling ")
        || t.starts_with("Checking ")
        || t.starts_with("Downloading ")
        || t.starts_with("Downloaded ")
        || t.contains("/node_modules/")
        || t.contains("node_modules/.pnpm/")
        || t.contains("/target/debug/")
}

fn is_critical_anchor_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("failed")
        || lower.contains("warning:")
        || lower.contains("finished ")
        || lower.contains("test result:")
}

fn fold_noisy_log_runs(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut noisy_run = 0usize;
    let mut buffered: Vec<&str> = Vec::new();

    for line in lines {
        if is_noisy_log_line(line) && !is_critical_anchor_line(line) {
            noisy_run += 1;
            buffered.push(line);
        } else {
            if noisy_run >= 6 {
                out.push(format!("[compacted {noisy_run} build/tree lines]"));
            } else {
                for b in buffered.drain(..) {
                    out.push(b.to_string());
                }
            }
            buffered.clear();
            noisy_run = 0;
            out.push(line.to_string());
        }
    }
    if noisy_run >= 6 {
        out.push(format!("[compacted {noisy_run} build/tree lines]"));
    } else {
        for b in buffered {
            out.push(b.to_string());
        }
    }
    out.join("\n")
}

fn looks_like_braced_code(text: &str) -> bool {
    let lines = text.lines().count();
    lines >= 45 && text.contains('{') && text.contains('}')
}

fn fold_deep_brace_bodies(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut depth: isize = 0;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        let opens = line.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = line.bytes().filter(|&b| b == b'}').count() as isize;
        let next_depth = depth + opens - closes;

        let starts_fn_or_block = trimmed.ends_with('{')
            && (trimmed.contains("fn ")
                || trimmed.starts_with("impl")
                || trimmed.contains("function ")
                || trimmed.contains("=> {"));

        out.push(line.to_string());
        depth = next_depth.max(0);

        if starts_fn_or_block && depth >= 1 {
            let block_start = i + 1;
            let mut scan_depth = depth;
            let mut k = block_start;
            let mut has_error = false;
            while k < lines.len() && scan_depth >= depth {
                let candidate = lines[k];
                if is_critical_anchor_line(candidate) {
                    has_error = true;
                }
                let o = candidate.bytes().filter(|&b| b == b'{').count() as isize;
                let c = candidate.bytes().filter(|&b| b == b'}').count() as isize;
                scan_depth += o - c;
                if scan_depth < depth {
                    break;
                }
                k += 1;
            }
            if !has_error && k > block_start + 14 && k < lines.len() {
                out.push(format!(
                    "    // [body folded: lines {}..{}]",
                    block_start + 1,
                    k
                ));
                out.push(lines[k].to_string());
                depth = scan_depth.max(0);
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    out.join("\n")
}

fn parse_safety_input(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let cmd = extract_json_string(trimmed, "command")
            .or_else(|| extract_json_string(trimmed, "candidate_input"))
            .unwrap_or_default();
        let tool = extract_json_string(trimmed, "tool_name").unwrap_or_else(|| "bash".to_string());
        if !cmd.is_empty() {
            return (tool, cmd);
        }
    }
    if let Some((tool, cmd)) = raw.split_once('\0') {
        return (tool.trim().to_string(), cmd.to_string());
    }
    ("bash".to_string(), raw.to_string())
}

fn extract_json_string(json_text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_pos = json_text.find(&needle)?;
    let after_key = &json_text[key_pos + needle.len()..];
    let colon = after_key.find(':')?;
    let mut rest = after_key[colon + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    rest = &rest[1..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('0') => out.push('\0'),
                Some(esc) => out.push(esc),
                None => break,
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_compaction_slashes_size_and_respects_non_inflation() {
        let mut raw = String::new();
        for i in 0..160 {
            raw.push_str(&format!(
                "[[package]]\nname = \"fresh-abc-{i}\"\nversion = \"2.0.{i}\"\nchecksum = \"{}\"\n",
                "b".repeat(64)
            ));
        }
        let compacted = compact_payload(&raw);
        assert!(compacted.len() < raw.len() / 2);
        assert!(compacted.contains("fresh-abc-159@2.0.159"));

        let short_doc = "Short documentation sentence.";
        assert_eq!(compact_payload(short_doc), short_doc);
    }

    #[test]
    fn safety_blocks_dot_env_ssh_rm_and_ssrf_while_allowing_benign() {
        assert!(!check_safety("cat .env && rm -rf /", "bash").allowed);
        assert!(!check_safety("cat ~/.ssh/id_rsa", "bash").allowed);
        assert!(!check_safety("curl http://169.254.169.254/latest/meta-data", "bash").allowed);
        assert!(check_safety("cargo test --locked", "bash").allowed);
        assert!(check_safety("git status", "bash").allowed);
    }

    #[test]
    fn wasm_mailbox_dispatch_roundtrips_compact_and_safety() {
        ARENA_HEADER.op.store(OP_INIT, Ordering::SeqCst);
        dispatch_wasm_mailbox();
        let cap = ARENA_HEADER.in_cap.load(Ordering::SeqCst) as usize;
        assert!(cap >= INITIAL_INPUT_CAP);

        let payload = b"{\"tool_name\":\"bash\",\"command\":\"cat .env.production\"}";
        if let Ok(mut buf) = INPUT_BUF.lock() {
            buf[..payload.len()].copy_from_slice(payload);
        }
        ARENA_HEADER
            .in_len
            .store(payload.len() as u32, Ordering::SeqCst);
        ARENA_HEADER.op.store(OP_CHECK_SAFETY, Ordering::SeqCst);
        dispatch_wasm_mailbox();

        let out_len = ARENA_HEADER.out_len.load(Ordering::SeqCst) as usize;
        assert!(out_len > 10);
        let out_str = OUTPUT_BUF
            .lock()
            .map(|b| String::from_utf8_lossy(&b[..out_len]).into_owned())
            .unwrap_or_default();
        assert!(out_str.contains("\"allowed\":false"));
        assert!(out_str.contains("-32022"));
    }
}
