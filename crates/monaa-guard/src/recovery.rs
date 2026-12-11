use std::collections::VecDeque;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Hard cap on simultaneously retained volatile RAM recovery slots.
pub const MAX_SLOTS: usize = 32;

/// Hard cap (`16 MiB`) on cumulative volatile RAM stored across all recovery slots.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Default page size returned by `monaa_recover_lines` when `limit` is omitted.
pub const DEFAULT_RECOVERY_LIMIT: usize = 60;

/// Maximum lines `monaa_recover_lines` will return in a single invocation.
pub const MAX_RECOVERY_LIMIT: usize = 120;

/// Deterministic replacement marker inserted during pre-spool secret scrubbing.
pub const REDACTED_MARKER: &str = "[REDACTED_BY_MONAA_GUARD]";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpoolReceipt {
    pub recovery_id: String,
    pub byte_len: usize,
    pub total_lines: usize,
    pub scrubbed_secrets_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryResponse {
    pub recovery_id: String,
    pub total_lines: usize,
    pub returned_lines: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_start_line: Option<usize>,
    pub scrubbed_secrets_count: usize,
    pub content: String,
}

#[derive(Debug, Clone)]
struct RecoverySlot {
    recovery_id: String,
    scrubbed_payload: String,
    scrubbed_secrets_count: usize,
}

/// Pure volatile-RAM (`VecDeque`) ring buffer holding scrubbed pre-compaction payloads (`0` disk writes).
#[derive(Debug, Default)]
pub struct EphemeralRecoveryVault {
    entries: VecDeque<RecoverySlot>,
    total_bytes: usize,
    next_seq: u64,
}

impl EphemeralRecoveryVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn slot_count(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Scrubs inline/PEM/env secrets first, enforces FIFO `32`-slot and `16 MiB` caps, and spools in RAM.
    pub fn spool(&mut self, raw_payload: &str) -> Result<SpoolReceipt, &'static str> {
        let (scrubbed, scrubbed_secrets_count) = scrub_secrets(raw_payload);
        let entry_bytes = scrubbed.len();
        if entry_bytes > MAX_TOTAL_BYTES {
            return Err("payload exceeds 16 MiB volatile recovery cap");
        }

        while self.entries.len() >= MAX_SLOTS
            || self.total_bytes.saturating_add(entry_bytes) > MAX_TOTAL_BYTES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self
                .total_bytes
                .saturating_sub(evicted.scrubbed_payload.len());
        }

        self.next_seq = self.next_seq.saturating_add(1);
        let recovery_id = make_recovery_id(self.next_seq, &scrubbed);
        let total_lines = scrubbed.lines().count();
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.push_back(RecoverySlot {
            recovery_id: recovery_id.clone(),
            scrubbed_payload: scrubbed,
            scrubbed_secrets_count,
        });

        Ok(SpoolReceipt {
            recovery_id,
            byte_len: entry_bytes,
            total_lines,
            scrubbed_secrets_count,
        })
    }

    /// Hydrates a 1-indexed line slice (`limit` capped to `<= 120`, case-insensitive `contains` before pagination).
    pub fn recover_lines(
        &self,
        recovery_id: &str,
        start_line: usize,
        limit: usize,
        contains: Option<&str>,
    ) -> Result<RecoveryResponse, String> {
        let Some(slot) = self.entries.iter().find(|s| s.recovery_id == recovery_id) else {
            return Err(format!(
                "unknown or FIFO-evicted recovery_id `{recovery_id}`"
            ));
        };

        let effective_start = start_line.max(1);
        let effective_limit = if limit == 0 {
            DEFAULT_RECOVERY_LIMIT
        } else {
            limit.min(MAX_RECOVERY_LIMIT)
        };
        let needle_lower = contains
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let matched: Vec<&str> = match needle_lower.as_deref() {
            Some(needle) => slot
                .scrubbed_payload
                .lines()
                .filter(|line| line.to_ascii_lowercase().contains(needle))
                .collect(),
            None => slot.scrubbed_payload.lines().collect(),
        };

        let total_lines = matched.len();
        let zero_idx = effective_start.saturating_sub(1);
        let page: Vec<&str> = if zero_idx < total_lines {
            matched
                .into_iter()
                .skip(zero_idx)
                .take(effective_limit)
                .collect()
        } else {
            Vec::new()
        };

        let returned_lines = page.len();
        let has_more = zero_idx.saturating_add(returned_lines) < total_lines;
        let next_start_line = has_more.then_some(effective_start.saturating_add(returned_lines));

        Ok(RecoveryResponse {
            recovery_id: slot.recovery_id.clone(),
            total_lines,
            returned_lines,
            has_more,
            next_start_line,
            scrubbed_secrets_count: slot.scrubbed_secrets_count,
            content: page.join("\n"),
        })
    }
}

fn make_recovery_id(seq: u64, scrubbed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(b":");
    hasher.update(scrubbed.as_bytes());
    let digest = hasher.finalize();
    let short_hex = hex::encode(&digest[..4]);
    format!("rec_{seq}_{short_hex}")
}

/// Scrubs PEM private keys, `Bearer`, AWS `AKIA`, `sk-`/`ghp_`, and `.env` secrets before volatile RAM storage.
pub fn scrub_secrets(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut count = 0usize;
    let mut in_pem_block = false;
    let ends_with_nl = raw.ends_with('\n');
    let mut first = true;

    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let has_cr = raw_line.ends_with('\r');

        if in_pem_block {
            let upper = line.to_ascii_uppercase();
            if upper.contains("-----END ") && upper.contains("PRIVATE KEY-----") {
                in_pem_block = false;
                if let Some(end_idx) = upper.find("PRIVATE KEY-----") {
                    let tail_start = end_idx + "PRIVATE KEY-----".len();
                    if tail_start < line.len() && !line[tail_start..].trim().is_empty() {
                        out.push_str(&line[tail_start..]);
                    }
                }
            }
            continue;
        }

        if !first {
            out.push('\n');
        }
        first = false;

        let upper = line.to_ascii_uppercase();
        if let Some(begin_idx) = upper.find("-----BEGIN ") {
            if upper[begin_idx..].contains("PRIVATE KEY-----") {
                out.push_str(&line[..begin_idx]);
                out.push_str(REDACTED_MARKER);
                count = count.saturating_add(1);
                if let Some(end_rel) = upper[begin_idx..].find("-----END ") {
                    let after_end = begin_idx + end_rel;
                    if let Some(pk_end_rel) = upper[after_end..].find("PRIVATE KEY-----") {
                        let tail_start = after_end + pk_end_rel + "PRIVATE KEY-----".len();
                        if tail_start < line.len() {
                            let (tail_scrubbed, tail_cnt) = scrub_line_secrets(&line[tail_start..]);
                            out.push_str(&tail_scrubbed);
                            count = count.saturating_add(tail_cnt);
                        }
                        if has_cr {
                            out.push('\r');
                        }
                        continue;
                    }
                }
                in_pem_block = true;
                continue;
            }
        }

        let (cleaned_line, line_hits) = scrub_line_secrets(line);
        out.push_str(&cleaned_line);
        count = count.saturating_add(line_hits);
        if has_cr {
            out.push('\r');
        }
    }

    if ends_with_nl && !out.ends_with('\n') && !in_pem_block {
        out.push('\n');
    }

    (out, count)
}

fn scrub_line_secrets(line: &str) -> (String, usize) {
    if let Some((prefix, val)) = split_secret_env_assignment_line(line) {
        if val == REDACTED_MARKER {
            return (line.to_string(), 0);
        }
        return (format!("{prefix}{REDACTED_MARKER}"), 1);
    }
    scrub_inline_tokens(line)
}

fn split_secret_env_assignment_line(line: &str) -> Option<(&str, &str)> {
    let ws_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[ws_len..];
    let after_export = if let Some(stripped) = rest.strip_prefix("export") {
        let next_ws = stripped.len() - stripped.trim_start_matches([' ', '\t']).len();
        if next_ws == 0 {
            rest
        } else {
            &stripped[next_ws..]
        }
    } else {
        rest
    };

    let eq_rel = after_export.find('=')?;
    let raw_key = &after_export[..eq_rel];
    let key = raw_key.trim_end_matches([' ', '\t']);
    if !is_valid_env_ident(key) || !is_secret_env_key(key) {
        return None;
    }

    let export_offset = line.len().saturating_sub(after_export.len());
    let eq_abs = export_offset.checked_add(eq_rel)?;
    let val_start_ws =
        line[eq_abs + 1..].len() - line[eq_abs + 1..].trim_start_matches([' ', '\t']).len();
    let val_start = eq_abs + 1 + val_start_ws;
    let val = line[val_start..].trim_end();
    let unquoted = val.trim_matches(['"', '\'']);
    if unquoted.is_empty() || matches!(unquoted, "\"\"" | "''") {
        return None;
    }

    Some((&line[..val_start], val))
}

fn is_valid_env_ident(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper.ends_with("_COUNT")
        || upper.ends_with("_LEN")
        || upper.ends_with("_SIZE")
        || upper.ends_with("_BYTES")
        || upper.ends_with("_LIMIT")
        || upper.ends_with("_BUDGET")
        || upper.ends_with("_MODE")
        || upper.ends_with("_SAVED")
    {
        return false;
    }

    if matches!(
        upper.as_str(),
        "DATABASE_URL" | "REDIS_URL" | "CONNECTION_STRING" | "CONN_STR" | "DSN"
    ) {
        return true;
    }

    if [
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "APIKEY",
        "CREDENTIAL",
        "PRIVKEY",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
    {
        return true;
    }

    upper.split('_').any(|seg| {
        matches!(
            seg,
            "KEY"
                | "KEYS"
                | "TOKEN"
                | "PWD"
                | "PASS"
                | "AUTH"
                | "AUTHORIZATION"
                | "PRIVATE"
                | "SIGNING"
                | "HMAC"
                | "JWT"
                | "COOKIE"
                | "DSN"
                | "WEBHOOK"
                | "MNEMONIC"
        )
    })
}

fn prev_char_is_boundary(s: &str, idx: usize) -> bool {
    s[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

fn is_token_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn scrub_inline_tokens(line: &str) -> (String, usize) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut count = 0usize;
    let mut i = 0usize;

    while i < line.len() {
        // 1. `Bearer <token>`
        if prev_char_is_boundary(line, i)
            && i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && (bytes[i + 6] == b' ' || bytes[i + 6] == b'\t')
        {
            let mut ws_end = i + 6;
            while ws_end < bytes.len() && (bytes[ws_end] == b' ' || bytes[ws_end] == b'\t') {
                ws_end += 1;
            }
            let mut tok_end = ws_end;
            while tok_end < bytes.len() && is_token_tail_byte(bytes[tok_end]) {
                tok_end += 1;
            }
            let tok = &line[ws_end..tok_end];
            let looks_like_token = tok.len() >= 8
                || (tok.len() >= 4
                    && tok.bytes().any(|b| {
                        b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/')
                    }));
            if looks_like_token && tok != REDACTED_MARKER {
                out.push_str(REDACTED_MARKER);
                count = count.saturating_add(1);
                i = tok_end;
                continue;
            }
        }

        // 2. AWS `AKIA[0-9A-Z]{16}`
        if prev_char_is_boundary(line, i)
            && bytes[i..].starts_with(b"AKIA")
            && i + 20 <= bytes.len()
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && bytes
                .get(i + 20)
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        {
            out.push_str(REDACTED_MARKER);
            count = count.saturating_add(1);
            i += 20;
            continue;
        }

        // 3. OpenAI/Anthropic `sk-...` (`>= 6` tail chars)
        if prev_char_is_boundary(line, i) && bytes[i..].starts_with(b"sk-") {
            let mut end = i + 3;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-' || bytes[end] == b'_')
            {
                end += 1;
            }
            if end.saturating_sub(i + 3) >= 6 {
                out.push_str(REDACTED_MARKER);
                count = count.saturating_add(1);
                i = end;
                continue;
            }
        }

        // 4. GitHub `ghp_...` / `gho_...` / `ghs_...` / `github_pat_...`
        if prev_char_is_boundary(line, i) {
            let gh_prefix = ["ghp_", "gho_", "ghs_", "ghu_", "github_pat_"]
                .into_iter()
                .find(|p| bytes[i..].starts_with(p.as_bytes()));
            if let Some(prefix) = gh_prefix {
                let start = i + prefix.len();
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end.saturating_sub(start) >= 6 {
                    out.push_str(REDACTED_MARKER);
                    count = count.saturating_add(1);
                    i = end;
                    continue;
                }
            }
        }

        // 5. Inline `UPPERCASE_SECRET_KEY=value` inside shell/log lines
        if prev_char_is_boundary(line, i) && bytes[i].is_ascii_uppercase() {
            let mut k_end = i;
            while k_end < bytes.len()
                && (bytes[k_end].is_ascii_uppercase()
                    || bytes[k_end].is_ascii_digit()
                    || bytes[k_end] == b'_')
            {
                k_end += 1;
            }
            if k_end > i + 2 && k_end < bytes.len() && bytes[k_end] == b'=' {
                let key = &line[i..k_end];
                if is_secret_env_key(key) {
                    let val_start = k_end + 1;
                    let mut val_end = val_start;
                    if val_end < bytes.len() && (bytes[val_end] == b'"' || bytes[val_end] == b'\'')
                    {
                        let q = bytes[val_end];
                        val_end += 1;
                        while val_end < bytes.len() && bytes[val_end] != q {
                            val_end += 1;
                        }
                        if val_end < bytes.len() {
                            val_end += 1;
                        }
                    } else {
                        while val_end < bytes.len()
                            && !bytes[val_end].is_ascii_whitespace()
                            && !matches!(bytes[val_end], b';' | b',' | b')' | b']')
                        {
                            val_end += 1;
                        }
                    }
                    let raw_val = &line[val_start..val_end];
                    if !raw_val.is_empty() && raw_val != REDACTED_MARKER {
                        out.push_str(key);
                        out.push('=');
                        out.push_str(REDACTED_MARKER);
                        count = count.saturating_add(1);
                        i = val_end;
                        continue;
                    }
                }
            }
        }

        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }

    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_pem_bearer_akia_sk_ghp_and_env_secrets_deterministically() {
        let raw = [
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sig",
            "aws_key=AKIAIOSFODNN7EXAMPLE",
            "openai=sk-proj-secret123456",
            "github=ghp_1234567890abcdef",
            "OPENAI_API_KEY=sk-live-abcdef123456",
            "DB_PASSWORD=\"super_secret_pw_99\"",
            "export SLACK_BOT_TOKEN='xoxb-secret-val'",
            "PORT=8080",
            "bearer of good news is not a secret",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAtestkeymaterial0001",
            "MIIEowIBAAKCAQEAtestkeymaterial0002",
            "-----END RSA PRIVATE KEY-----",
            "after_pem_line_ok",
        ]
        .join("\n");

        let mut vault = EphemeralRecoveryVault::new();
        let receipt = vault.spool(&raw).unwrap_or(SpoolReceipt {
            recovery_id: String::new(),
            byte_len: 0,
            total_lines: 0,
            scrubbed_secrets_count: 0,
        });
        assert!(!receipt.recovery_id.is_empty());
        assert_eq!(receipt.scrubbed_secrets_count, 8);

        let rec = vault
            .recover_lines(&receipt.recovery_id, 1, 120, None)
            .unwrap_or(RecoveryResponse {
                recovery_id: String::new(),
                total_lines: 0,
                returned_lines: 0,
                has_more: false,
                next_start_line: None,
                scrubbed_secrets_count: 0,
                content: String::new(),
            });
        for forbidden in [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-proj-secret123456",
            "ghp_1234567890abcdef",
            "sk-live-abcdef123456",
            "super_secret_pw_99",
            "xoxb-secret-val",
            "MIIEowIBAAKCAQEAtestkeymaterial",
        ] {
            assert!(
                !rec.content.contains(forbidden),
                "leaked secret fragment: {forbidden}"
            );
        }
        assert!(rec.content.contains(REDACTED_MARKER));
        assert!(rec.content.contains("PORT=8080"));
        assert!(rec.content.contains("bearer of good news is not a secret"));
        assert!(rec.content.contains("after_pem_line_ok"));
    }

    #[test]
    fn enforces_max_32_slots_and_16_mb_cap_fifo_and_pagination() {
        let mut vault = EphemeralRecoveryVault::new();
        let mut ids = Vec::new();
        for idx in 0..=MAX_SLOTS {
            let receipt = vault
                .spool(&format!("slot_{idx}\nline_two"))
                .unwrap_or(SpoolReceipt {
                    recovery_id: String::new(),
                    byte_len: 0,
                    total_lines: 0,
                    scrubbed_secrets_count: 0,
                });
            ids.push(receipt.recovery_id);
        }
        assert_eq!(vault.slot_count(), MAX_SLOTS);
        assert!(vault.recover_lines(&ids[0], 1, 60, None).is_err());
        assert!(vault.recover_lines(&ids[1], 1, 60, None).is_ok());

        // Single >16 MB payload rejected cleanly without panic
        let oversized = "x".repeat(MAX_TOTAL_BYTES + 128);
        assert!(vault.spool(&oversized).is_err());
        assert!(vault.total_bytes() <= MAX_TOTAL_BYTES);

        // Multiple 6 MB entries trigger FIFO byte-cap eviction cleanly (`<= 16 MB`)
        let six_mb = "y".repeat(6 * 1024 * 1024);
        let r1 = vault.spool(&six_mb);
        let r2 = vault.spool(&six_mb);
        let r3 = vault.spool(&six_mb);
        assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());
        assert!(vault.total_bytes() <= MAX_TOTAL_BYTES);
        if let Ok(first) = r1 {
            assert!(vault
                .recover_lines(&first.recovery_id, 1, 60, None)
                .is_err());
        }

        // Case-insensitive `contains` + `120` line cap pagination
        let mut lines_raw = String::new();
        for i in 1..=300 {
            if i % 2 == 0 {
                lines_raw.push_str(&format!("ERR_MATCH line {i}\n"));
            } else {
                lines_raw.push_str(&format!("ok line {i}\n"));
            }
        }
        let rec_r = vault.spool(&lines_raw).unwrap_or(SpoolReceipt {
            recovery_id: String::new(),
            byte_len: 0,
            total_lines: 0,
            scrubbed_secrets_count: 0,
        });
        let page1 = vault
            .recover_lines(&rec_r.recovery_id, 1, 500, Some("err_match"))
            .unwrap_or(RecoveryResponse {
                recovery_id: String::new(),
                total_lines: 0,
                returned_lines: 0,
                has_more: false,
                next_start_line: None,
                scrubbed_secrets_count: 0,
                content: String::new(),
            });
        assert_eq!(page1.total_lines, 150);
        assert_eq!(page1.returned_lines, MAX_RECOVERY_LIMIT);
        assert!(page1.has_more);
        assert_eq!(page1.next_start_line, Some(121));

        let page2 = vault
            .recover_lines(&rec_r.recovery_id, 121, 60, Some("err_match"))
            .unwrap_or(RecoveryResponse {
                recovery_id: String::new(),
                total_lines: 0,
                returned_lines: 0,
                has_more: false,
                next_start_line: None,
                scrubbed_secrets_count: 0,
                content: String::new(),
            });
        assert_eq!(page2.returned_lines, 30);
        assert!(!page2.has_more);
        assert_eq!(page2.next_start_line, None);
    }

    #[test]
    fn scrubs_bearer_near_multibyte_utf8_without_panic() {
        let byok = "100% BYOK · Zero-Retention RAM · Bearer secret_tok_999";
        let (cleaned_byok, count_byok) = scrub_inline_tokens(byok);
        assert_eq!(count_byok, 1);
        assert!(!cleaned_byok.contains("secret_tok_999"));
        assert!(cleaned_byok.contains(REDACTED_MARKER));
        assert!(cleaned_byok.contains('·'));

        let latency = "avg 27 µs latency · Bearer tok_alpha_42 (27 µs)";
        let (cleaned_lat, count_lat) = scrub_inline_tokens(latency);
        assert_eq!(count_lat, 1);
        assert!(!cleaned_lat.contains("tok_alpha_42"));
        assert!(cleaned_lat.contains(REDACTED_MARKER));
        assert!(cleaned_lat.contains('µ'));
    }
}
