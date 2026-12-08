use serde::{Deserialize, Serialize};

use crate::compactor::is_protected_error_or_warn_line;

pub const DEFAULT_KEEP_RECENT: usize = 4;
const BYTES_PER_TOKEN: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub is_pinned: bool,
    #[serde(default)]
    pub has_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionResult {
    pub turns: Vec<Turn>,
    pub evicted_turns: usize,
    pub tokens_before: u64,
    pub tokens_after: u64,
    pub tokens_saved: u64,
}

pub fn estimate_turn_tokens(turn: &Turn) -> u64 {
    u64::try_from(turn.content.len())
        .unwrap_or(u64::MAX)
        .div_ceil(BYTES_PER_TOKEN)
}

fn has_wef_severity_line(line: &str) -> bool {
    let t = line.trim_start();
    [
        "W/", "E/", "F/", "[W]", "[E]", "[F]", "W:", "E:", "F:", "W ", "E ", "F ",
    ]
    .iter()
    .any(|prefix| t.starts_with(prefix))
}

fn has_error_or_security_signal(content: &str) -> bool {
    if [
        "-32020",
        "-32021",
        "-32022",
        "-32023",
        "SelfProtectionBlock",
        "BLOCKED",
    ]
    .iter()
    .any(|pat| content.contains(pat))
    {
        return true;
    }
    content
        .lines()
        .any(|line| is_protected_error_or_warn_line(line) || has_wef_severity_line(line))
}

fn is_eviction_stub(content: &str) -> bool {
    let trimmed = content.trim();
    trimmed.starts_with("[evicted ") && trimmed.ends_with(" tokens reclaimed]")
}

fn is_preserved_turn(turn: &Turn, idx: usize, total: usize, keep_recent: usize) -> bool {
    idx >= total.saturating_sub(keep_recent)
        || turn.role.trim().eq_ignore_ascii_case("system")
        || turn.is_pinned
        || turn.has_error
        || is_eviction_stub(&turn.content)
        || has_error_or_security_signal(&turn.content)
}

fn flush_evicted_span(out: &mut Vec<Turn>, span_count: &mut usize, span_tokens: &mut u64) {
    if *span_count > 0 {
        out.push(Turn {
            role: "system".to_string(),
            content: format!(
                "[evicted {} stale turns; {} tokens reclaimed]",
                *span_count, *span_tokens
            ),
            is_pinned: false,
            has_error: false,
        });
        *span_count = 0;
        *span_tokens = 0;
    }
}

fn rebuild_evicted_turns(
    turns: &[Turn],
    turn_tokens: &[u64],
    evicted: &[bool],
) -> (Vec<Turn>, usize) {
    let mut out = Vec::with_capacity(turns.len());
    let mut span_count = 0usize;
    let mut span_tokens = 0u64;
    let mut evicted_total = 0usize;

    for (idx, turn) in turns.iter().enumerate() {
        if evicted.get(idx).copied().unwrap_or(false) {
            span_count = span_count.saturating_add(1);
            span_tokens = span_tokens.saturating_add(turn_tokens.get(idx).copied().unwrap_or(0));
            evicted_total = evicted_total.saturating_add(1);
        } else {
            flush_evicted_span(&mut out, &mut span_count, &mut span_tokens);
            out.push(turn.clone());
        }
    }
    flush_evicted_span(&mut out, &mut span_count, &mut span_tokens);
    (out, evicted_total)
}

/// Evicts oldest stale middle turns over `max_tokens`, always preserving `system`, pinned, error/security (`W/E/F`, `-32022`), and recent turns.
pub fn evict_session_history(
    turns: &[Turn],
    max_tokens: u64,
    keep_recent: usize,
) -> EvictionResult {
    let turn_tokens: Vec<u64> = turns.iter().map(estimate_turn_tokens).collect();
    let tokens_before: u64 = turn_tokens.iter().copied().sum();

    if turns.is_empty() || tokens_before <= max_tokens {
        return EvictionResult {
            turns: turns.to_vec(),
            evicted_turns: 0,
            tokens_before,
            tokens_after: tokens_before,
            tokens_saved: 0,
        };
    }

    let evictable: Vec<usize> = turns
        .iter()
        .enumerate()
        .filter(|(idx, turn)| !is_preserved_turn(turn, *idx, turns.len(), keep_recent))
        .map(|(idx, _)| idx)
        .collect();

    if evictable.is_empty() {
        return EvictionResult {
            turns: turns.to_vec(),
            evicted_turns: 0,
            tokens_before,
            tokens_after: tokens_before,
            tokens_saved: 0,
        };
    }

    let mut evicted = vec![false; turns.len()];
    let mut best_turns = turns.to_vec();
    let mut best_evicted = 0usize;
    let mut best_tokens = tokens_before;

    for idx in evictable {
        evicted[idx] = true;
        let (candidate, evicted_count) = rebuild_evicted_turns(turns, &turn_tokens, &evicted);
        let candidate_tokens: u64 = candidate.iter().map(estimate_turn_tokens).sum();

        if candidate_tokens < best_tokens {
            best_turns = candidate;
            best_evicted = evicted_count;
            best_tokens = candidate_tokens;
        }
        if candidate_tokens <= max_tokens {
            break;
        }
    }

    if best_tokens >= tokens_before {
        return EvictionResult {
            turns: turns.to_vec(),
            evicted_turns: 0,
            tokens_before,
            tokens_after: tokens_before,
            tokens_saved: 0,
        };
    }

    let tokens_saved = tokens_before.saturating_sub(best_tokens);
    EvictionResult {
        turns: best_turns,
        evicted_turns: best_evicted,
        tokens_before,
        tokens_after: best_tokens,
        tokens_saved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_turn(role: &str, content: &str, is_pinned: bool, has_error: bool) -> Turn {
        Turn {
            role: role.to_string(),
            content: content.to_string(),
            is_pinned,
            has_error,
        }
    }

    #[test]
    fn preserves_system_pinned_error_security_and_recent_while_evicting_stale_middle() {
        let stale_body_a = "directory listing chunk alpha ".repeat(14);
        let stale_body_b = "directory listing chunk beta ".repeat(14);
        let stale_body_c = "verbose compiler note gamma ".repeat(14);

        let turns = vec![
            mk_turn("system", "Strict workspace rules active.", false, false),
            mk_turn("user", &stale_body_a, false, false),
            mk_turn("assistant", &stale_body_b, false, false),
            mk_turn(
                "assistant",
                "E1129 00:15:33.100 router.go:99] upstream handshake failed (-32022)",
                false,
                false,
            ),
            mk_turn(
                "user",
                "Pinned invariant: keep schema under 680 tokens.",
                true,
                false,
            ),
            mk_turn("assistant", &stale_body_c, false, false),
            mk_turn("user", "Recent 1: fix test", false, false),
            mk_turn("assistant", "Recent 2: edited lib.rs", false, false),
            mk_turn("user", "Recent 3: run cargo test", false, false),
            mk_turn("assistant", "Recent 4: all green", false, false),
        ];

        let res = evict_session_history(&turns, 160, DEFAULT_KEEP_RECENT);
        assert_eq!(res.evicted_turns, 3);
        assert!(res.tokens_saved > 0);
        assert!(res.tokens_after <= 160);
        assert!(res.tokens_after < res.tokens_before);

        let joined: Vec<&str> = res.turns.iter().map(|t| t.content.as_str()).collect();
        assert_eq!(joined[0], "Strict workspace rules active.");
        assert!(joined[1].starts_with("[evicted 2 stale turns; "));
        assert!(joined[1].ends_with(" tokens reclaimed]"));
        assert!(joined
            .iter()
            .any(|c| c.contains("E1129 00:15:33.100") && c.contains("-32022")));
        assert!(joined
            .iter()
            .any(|c| c.contains("Pinned invariant: keep schema under 680 tokens.")));
        assert!(joined
            .iter()
            .any(|c| c.starts_with("[evicted 1 stale turns; ")));
        for recent in [
            "Recent 1: fix test",
            "Recent 2: edited lib.rs",
            "Recent 3: run cargo test",
            "Recent 4: all green",
        ] {
            assert!(joined.contains(&recent), "missing recent turn: {recent}");
        }
        assert!(!joined.contains(&stale_body_a.as_str()));
        assert!(!joined.contains(&stale_body_b.as_str()));
        assert!(!joined.contains(&stale_body_c.as_str()));
    }

    #[test]
    fn preserves_wef_log_lines_has_error_flag_and_noops_under_budget() {
        let turns = vec![
            mk_turn("user", "W/NetworkGuard: retrying TLS", false, false),
            mk_turn("assistant", "Explicit flag error", false, true),
            mk_turn("user", "F1129 01:00:00.000 fatal crash", false, false),
            mk_turn("assistant", "Short recent reply", false, false),
        ];
        // Even with max_tokens = 1, every turn is error/W-E-F/recent, so 0 turns can be evicted.
        let untouched = evict_session_history(&turns, 1, 1);
        assert_eq!(untouched.evicted_turns, 0);
        assert_eq!(untouched.tokens_after, untouched.tokens_before);
        assert_eq!(untouched.turns.len(), 4);

        // Under budget -> 0 evictions.
        let under = evict_session_history(&turns, 10_000, 1);
        assert_eq!(under.evicted_turns, 0);
        assert_eq!(under.tokens_saved, 0);
    }
}
