#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EffortTier {
    Low,
    Medium,
    High,
}

impl EffortTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EffortDecision {
    pub tier: EffortTier,
    pub suggested_model_class: &'static str,
    pub max_output_tokens: u32,
    pub reason: String,
}

const HIGH_COMPLEXITY_KEYWORDS: &[&str] = &[
    "architect",
    "security",
    "audit",
    "race condition",
    "deadlock",
    "concurrency",
    "refactor",
    "migrate",
    "design",
    "root cause",
    "exploit",
    "vulnerability",
    "consensus",
    "distributed",
    "cryptograph",
    "debug",
];

const MEDIUM_ACTION_KEYWORDS: &[&str] = &[
    "implement",
    "fix",
    "write",
    "build",
    "test",
    "patch",
    "edit",
    "explain",
    "compare",
    "review",
    "optimi",
    "add ",
];

const LOW_TRIVIAL_KEYWORDS: &[&str] = &[
    "format",
    "rename",
    "typo",
    "list",
    "status",
    "version",
    "ping",
    "hello",
    "check",
    "summarize",
    "count",
    "what is",
    "show ",
];

/// Bounded O(1)-window (<10 us) deterministic effort classifier across `low`, `medium`, and `high` tiers.
pub fn classify_effort(
    prompt: &str,
    payload_tokens: u64,
    error_lines: u64,
    security_triggered: bool,
) -> EffortDecision {
    if security_triggered {
        return EffortDecision {
            tier: EffortTier::High,
            suggested_model_class: "frontier-reasoning",
            max_output_tokens: 4096,
            reason: "firewall security rule triggered; high-rigor reasoning required".to_string(),
        };
    }

    // Cap scan window cleanly at <= 1024 bytes on a valid UTF-8 boundary so latency stays < 10 us even on huge prompts.
    let mut scan_end = prompt.len().min(1024);
    while scan_end > 0 && !prompt.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    let lower = prompt[..scan_end].to_ascii_lowercase();

    if error_lines >= 5
        || payload_tokens >= 8_000
        || HIGH_COMPLEXITY_KEYWORDS.iter().any(|k| lower.contains(k))
    {
        return EffortDecision {
            tier: EffortTier::High,
            suggested_model_class: "frontier-reasoning",
            max_output_tokens: 4096,
            reason: format!(
                "high-complexity workload (payload_tokens={payload_tokens}, error_lines={error_lines})"
            ),
        };
    }

    let has_medium_kw = MEDIUM_ACTION_KEYWORDS.iter().any(|k| lower.contains(k));
    let has_low_kw = LOW_TRIVIAL_KEYWORDS.iter().any(|k| lower.contains(k));
    let is_short_low =
        prompt.len() <= 160 && (has_low_kw || (prompt.len() <= 80 && !has_medium_kw));

    if error_lines == 0 && payload_tokens <= 1_000 && !has_medium_kw && is_short_low {
        return EffortDecision {
            tier: EffortTier::Low,
            suggested_model_class: "fast-mini",
            max_output_tokens: 512,
            reason: format!(
                "lightweight lookup/trivial transform (payload_tokens={payload_tokens}, error_lines=0)"
            ),
        };
    }

    EffortDecision {
        tier: EffortTier::Medium,
        suggested_model_class: "balanced-sonnet",
        max_output_tokens: 1536,
        reason: format!(
            "standard implementation/triage task (payload_tokens={payload_tokens}, error_lines={error_lines})"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effort_router_classifies_all_three_tiers_under_ten_microseconds() {
        let low = classify_effort("rename var x to y", 120, 0, false);
        assert_eq!(low.tier, EffortTier::Low);
        assert_eq!(low.suggested_model_class, "fast-mini");
        assert_eq!(low.max_output_tokens, 512);

        let med = classify_effort("implement retry helper with unit test", 1_500, 2, false);
        assert_eq!(med.tier, EffortTier::Medium);
        assert_eq!(med.suggested_model_class, "balanced-sonnet");
        assert_eq!(med.max_output_tokens, 1536);

        let high_sec = classify_effort("show env file", 50, 0, true);
        assert_eq!(high_sec.tier, EffortTier::High);
        assert_eq!(high_sec.suggested_model_class, "frontier-reasoning");
        assert_eq!(high_sec.max_output_tokens, 4096);

        let high_arch = classify_effort("audit distributed deadlock race condition", 500, 0, false);
        assert_eq!(high_arch.tier, EffortTier::High);

        let high_err = classify_effort("check logs", 400, 12, false);
        assert_eq!(high_err.tier, EffortTier::High);

        // Latency sanity guard across 1,000 calls.
        let start = std::time::Instant::now();
        for _ in 0..1_000 {
            let _ = classify_effort("implement feature with tests", 2_000, 1, false);
        }
        let elapsed_ns = start.elapsed().as_nanos();
        let budget_ns: u128 = if cfg!(debug_assertions) {
            100_000
        } else {
            10_000
        };
        assert!(
            elapsed_ns / 1_000 < budget_ns,
            "mean latency exceeded {budget_ns} ns: {} ns",
            elapsed_ns / 1_000
        );
    }
}
