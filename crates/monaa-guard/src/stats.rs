use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::GuardError;

/// Default multi-turn context replay horizon (`O(N^2)` prefix/bloat replay window).
pub const DEFAULT_REPLAY_HORIZON: u64 = 24;
const SHARD_SCHEMA_VERSION: &str = "monaa-wire-v1";
const BYTES_PER_TOKEN: u64 = 4;
const CACHED_DIRECT_USD_PER_1M: f64 = 3.75;
const CACHED_REPLAY_USD_PER_1M: f64 = 0.30;
const UNCACHED_USD_PER_1M: f64 = 3.00;

/// Lock-free per-PID atomic wire-delta counter tracking direct compaction & O(N^2) replay savings.
#[derive(Debug)]
pub struct WireStats {
    pid: u32,
    boot_ms: u64,
    server_label: String,
    horizon: u64,
    turns_observed: AtomicU64,
    raw_bytes_in: AtomicU64,
    compacted_bytes_out: AtomicU64,
    raw_tokens_in: AtomicU64,
    compacted_tokens_out: AtomicU64,
    replay_tokens_saved: AtomicU64,
    threats_blocked: AtomicU64,
    bloat_lines_stripped: AtomicU64,
    loop_echoes_collapsed: AtomicU64,
}

/// Sealed per-PID JSON shard written atomically under `~/.monaa/shards/shard-<pid>-<boot_ms>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireShard {
    pub schema_version: String,
    pub pid: u32,
    pub boot_ms: u64,
    pub updated_at_ms: u64,
    pub server_label: String,
    pub turns_observed: u64,
    pub raw_bytes_in: u64,
    pub compacted_bytes_out: u64,
    pub raw_tokens_in: u64,
    pub compacted_tokens_out: u64,
    pub replay_tokens_saved: u64,
    pub threats_blocked: u64,
    pub bloat_lines_stripped: u64,
    pub loop_echoes_collapsed: u64,
    pub sha256_receipt: String,
}

/// Verified per-shard status included in `--shards` and JSON outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShardBreakdown {
    pub file_name: String,
    pub pid: u32,
    pub boot_ms: u64,
    pub server_label: String,
    pub turns_observed: u64,
    pub raw_bytes_in: u64,
    pub compacted_bytes_out: u64,
    pub raw_tokens_in: u64,
    pub compacted_tokens_out: u64,
    pub replay_tokens_saved: u64,
    pub threats_blocked: u64,
    pub sha256_receipt: String,
    pub verified: bool,
}

/// Verified aggregate multi-shard rollup report across all active/historical proxy shards.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RollupReport {
    pub shards_dir: String,
    pub shard_count: usize,
    pub verified: bool,
    pub tampered_shards: Vec<String>,
    pub turns_observed: u64,
    pub raw_bytes_in: u64,
    pub compacted_bytes_out: u64,
    pub raw_tokens_in: u64,
    pub compacted_tokens_out: u64,
    pub direct_saved_tokens: u64,
    pub replay_saved_tokens: u64,
    pub total_session_saved_tokens: u64,
    pub threats_blocked: u64,
    pub bloat_lines_stripped: u64,
    pub loop_echoes_collapsed: u64,
    pub reduction_percent: f64,
    pub effective_quota_multiplier: f64,
    pub api_cost_avoided_cached_usd: f64,
    pub api_cost_avoided_uncached_usd: f64,
    pub worm_receipt: String,
    pub shards: Vec<ShardBreakdown>,
}

/// Compatibility alias for `RollupReport`.
pub type WireRollup = RollupReport;

/// Explicit input counters for creating a sealed WORM shard snapshot.
#[derive(Debug, Clone, Copy, Default)]
pub struct ShardSeedCounters {
    pub turns_observed: u64,
    pub raw_bytes_in: u64,
    pub compacted_bytes_out: u64,
    pub raw_tokens_in: u64,
    pub compacted_tokens_out: u64,
    pub replay_tokens_saved: u64,
    pub threats_blocked: u64,
    pub bloat_lines_stripped: u64,
    pub loop_echoes_collapsed: u64,
}

impl WireStats {
    /// Initializes a zeroed lock-free per-PID wire-delta telemetry recorder.
    pub fn new(pid: u32, boot_ms: u64, server_label: impl Into<String>) -> Self {
        Self {
            pid,
            boot_ms,
            server_label: normalize_server_label(&server_label.into()),
            horizon: DEFAULT_REPLAY_HORIZON,
            turns_observed: AtomicU64::new(0),
            raw_bytes_in: AtomicU64::new(0),
            compacted_bytes_out: AtomicU64::new(0),
            raw_tokens_in: AtomicU64::new(0),
            compacted_tokens_out: AtomicU64::new(0),
            replay_tokens_saved: AtomicU64::new(0),
            threats_blocked: AtomicU64::new(0),
            bloat_lines_stripped: AtomicU64::new(0),
            loop_echoes_collapsed: AtomicU64::new(0),
        }
    }

    /// Overrides the remaining-turn replay horizon used by O(N^2) savings accounting.
    pub fn with_horizon(mut self, horizon: u64) -> Self {
        self.horizon = horizon;
        self
    }

    /// Allocation-free byte-slice token estimator matching MONAA's 4-byte token baseline.
    #[inline]
    pub fn estimate_tokens_fast(payload: &[u8]) -> u64 {
        if payload.is_empty() {
            return 0;
        }
        u64::try_from(payload.len())
            .unwrap_or(u64::MAX)
            .div_ceil(BYTES_PER_TOKEN)
    }

    /// Computes remaining context replays at 1-based turn index `turn_idx`.
    #[inline]
    pub fn remaining_replays(&self, turn_idx: u64) -> u64 {
        self.horizon.saturating_sub(turn_idx).saturating_add(1)
    }

    /// Records one observed proxy turn from raw/compacted payloads with zero heap allocations.
    pub fn record_turn_payload(
        &self,
        raw_payload: &[u8],
        compacted_payload: &[u8],
        bloat_lines: u64,
        loop_echoes: u64,
    ) {
        let turn_idx = self
            .turns_observed
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let raw_b = u64::try_from(raw_payload.len()).unwrap_or(u64::MAX);
        let comp_b = u64::try_from(compacted_payload.len()).unwrap_or(u64::MAX);
        let raw_t = Self::estimate_tokens_fast(raw_payload);
        let comp_t = Self::estimate_tokens_fast(compacted_payload);
        let delta_t = raw_t.saturating_sub(comp_t);
        let replay_saved = delta_t.saturating_mul(self.remaining_replays(turn_idx));

        self.raw_bytes_in.fetch_add(raw_b, Ordering::Relaxed);
        self.compacted_bytes_out
            .fetch_add(comp_b, Ordering::Relaxed);
        self.raw_tokens_in.fetch_add(raw_t, Ordering::Relaxed);
        self.compacted_tokens_out
            .fetch_add(comp_t, Ordering::Relaxed);
        self.replay_tokens_saved
            .fetch_add(replay_saved, Ordering::Relaxed);
        self.bloat_lines_stripped
            .fetch_add(bloat_lines, Ordering::Relaxed);
        self.loop_echoes_collapsed
            .fetch_add(loop_echoes, Ordering::Relaxed);
    }

    /// Increments the active wire threat block counter (`-32020`, `-32021`, `-32022`, `-32023`).
    pub fn record_block(&self) {
        self.threats_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a consistent relaxed snapshot sealed with its SHA-256 WORM receipt.
    pub fn snapshot(&self, updated_at_ms: u64) -> WireShard {
        WireShard::sealed(
            self.pid,
            self.boot_ms,
            updated_at_ms,
            self.server_label.clone(),
            ShardSeedCounters {
                turns_observed: self.turns_observed.load(Ordering::Relaxed),
                raw_bytes_in: self.raw_bytes_in.load(Ordering::Relaxed),
                compacted_bytes_out: self.compacted_bytes_out.load(Ordering::Relaxed),
                raw_tokens_in: self.raw_tokens_in.load(Ordering::Relaxed),
                compacted_tokens_out: self.compacted_tokens_out.load(Ordering::Relaxed),
                replay_tokens_saved: self.replay_tokens_saved.load(Ordering::Relaxed),
                threats_blocked: self.threats_blocked.load(Ordering::Relaxed),
                bloat_lines_stripped: self.bloat_lines_stripped.load(Ordering::Relaxed),
                loop_echoes_collapsed: self.loop_echoes_collapsed.load(Ordering::Relaxed),
            },
        )
    }

    /// Atomically persists the shard via `.json.tmp` -> `File::sync_all()` -> `fs::rename()`.
    pub fn flush_atomic(
        &self,
        shards_dir: &Path,
        updated_at_ms: u64,
    ) -> Result<PathBuf, GuardError> {
        let shard = self.snapshot(updated_at_ms);
        write_shard_atomic(shards_dir, &shard)
    }
}

impl WireShard {
    /// Constructs a sealed shard and computes its `monaa-wire-v1` SHA-256 digest.
    pub fn sealed(
        pid: u32,
        boot_ms: u64,
        updated_at_ms: u64,
        server_label: impl Into<String>,
        counters: ShardSeedCounters,
    ) -> Self {
        let mut shard = Self {
            schema_version: SHARD_SCHEMA_VERSION.to_string(),
            pid,
            boot_ms,
            updated_at_ms,
            server_label: normalize_server_label(&server_label.into()),
            turns_observed: counters.turns_observed,
            raw_bytes_in: counters.raw_bytes_in,
            compacted_bytes_out: counters.compacted_bytes_out,
            raw_tokens_in: counters.raw_tokens_in,
            compacted_tokens_out: counters.compacted_tokens_out,
            replay_tokens_saved: counters.replay_tokens_saved,
            threats_blocked: counters.threats_blocked,
            bloat_lines_stripped: counters.bloat_lines_stripped,
            loop_echoes_collapsed: counters.loop_echoes_collapsed,
            sha256_receipt: String::new(),
        };
        shard.sha256_receipt = sha256_hex(shard.canonical_payload().as_bytes());
        shard
    }

    /// Formats the canonical pipe-delimited string covered by `sha256_receipt`.
    pub fn canonical_payload(&self) -> String {
        format!(
            "monaa-wire-v1|turns={}|raw_b={}|comp_b={}|raw_t={}|comp_t={}|replay_saved={}|blocked={}",
            self.turns_observed,
            self.raw_bytes_in,
            self.compacted_bytes_out,
            self.raw_tokens_in,
            self.compacted_tokens_out,
            self.replay_tokens_saved,
            self.threats_blocked,
        )
    }

    /// Recomputes and validates the canonical `monaa-wire-v1` SHA-256 receipt.
    pub fn verify_integrity(&self) -> bool {
        if self.schema_version != SHARD_SCHEMA_VERSION || self.sha256_receipt.len() != 64 {
            return false;
        }
        let expected = sha256_hex(self.canonical_payload().as_bytes());
        self.sha256_receipt.eq_ignore_ascii_case(&expected)
    }
}

/// Resolves the shard directory, honoring explicit `--shards-dir`, `MONAA_GUARD_SHARDS_DIR`,
/// test-isolated `MONAA_GUARD_SAVINGS_PATH`, or `~/.monaa/shards`.
pub fn resolve_shards_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("MONAA_GUARD_SHARDS_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(savings_override) = std::env::var("MONAA_GUARD_SAVINGS_PATH") {
        let trimmed = savings_override.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return p
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join("shards");
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    {
        return PathBuf::from(home).join(".monaa").join("shards");
    }
    PathBuf::from(".monaa").join("shards")
}

/// Derives a concise server identifier from an upstream command string for `--shards` breakdown.
pub fn derive_server_label(upstream_cmd: &str) -> String {
    let tokens: Vec<&str> = upstream_cmd.split_whitespace().collect();
    if let Some(pkg) = tokens
        .iter()
        .find(|t| t.starts_with('@') || t.contains("server-") || t.contains("mcp"))
    {
        return normalize_server_label(pkg);
    }
    if let Some(first) = tokens.first() {
        let file_part = Path::new(first)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(first);
        return normalize_server_label(file_part);
    }
    "unknown-mcp".to_string()
}

fn normalize_server_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "monaa-proxy".to_string();
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if clean.is_empty() {
        "monaa-proxy".to_string()
    } else {
        clean
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Atomically writes `shard-<pid>-<boot_ms>.json` via `.json.tmp` + `sync_all()` + `rename()`.
pub fn write_shard_atomic(shards_dir: &Path, shard: &WireShard) -> Result<PathBuf, GuardError> {
    fs::create_dir_all(shards_dir)?;
    let base_name = format!("shard-{}-{}.json", shard.pid, shard.boot_ms);
    let final_path = shards_dir.join(&base_name);
    let tmp_path = shards_dir.join(format!("{base_name}.tmp"));

    let bytes = serde_json::to_vec_pretty(shard)
        .map_err(|e| GuardError::Config(format!("failed serializing shard JSON: {e}")))?;

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;

        #[cfg(unix)]
        {
            if let Ok(meta) = f.metadata() {
                let mut perms = meta.permissions();
                if (perms.mode() & 0o777) != 0o600 {
                    perms.set_mode(0o600);
                    let _ = fs::set_permissions(&tmp_path, perms);
                }
            }
        }

        f.write_all(&bytes)?;
        f.flush()?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

fn is_shard_json_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with("shard-") && name.ends_with(".json") && !name.ends_with(".json.tmp")
}

#[inline]
fn round_usd_4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

/// Computes `(api_cost_avoided_cached_usd, api_cost_avoided_uncached_usd)` using frontier rates:
/// cached = `direct * $3.75/1M + replay * $0.30/1M`; uncached = `(direct + replay) * $3.00/1M`.
pub fn compute_cost_avoided_usd(direct_saved_tokens: u64, replay_saved_tokens: u64) -> (f64, f64) {
    let direct_m = (direct_saved_tokens as f64) / 1_000_000.0;
    let replay_m = (replay_saved_tokens as f64) / 1_000_000.0;
    let total_m = (direct_saved_tokens.saturating_add(replay_saved_tokens) as f64) / 1_000_000.0;
    let cached =
        round_usd_4(direct_m * CACHED_DIRECT_USD_PER_1M + replay_m * CACHED_REPLAY_USD_PER_1M);
    let uncached = round_usd_4(total_m * UNCACHED_USD_PER_1M);
    (cached, uncached)
}

/// Computes effective wire quota multiplier (`raw / compacted.max(1)`), defaulting to `1.0`.
pub fn compute_quota_multiplier(raw_units: u64, compacted_units: u64) -> f64 {
    if raw_units > 0 {
        (raw_units as f64) / (compacted_units.max(1) as f64)
    } else {
        1.0
    }
}

/// Validates every `shard-*.json` file in `shards_dir` and aggregates deterministic rollup stats.
pub fn verify_and_rollup(shards_dir: &Path) -> Result<RollupReport, GuardError> {
    let mut shard_paths = Vec::new();
    if shards_dir.exists() {
        for entry in fs::read_dir(shards_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() && is_shard_json_file(&path) {
                shard_paths.push(path);
            }
        }
    }
    shard_paths.sort_unstable();

    let mut tampered_shards = Vec::new();
    let mut shards = Vec::with_capacity(shard_paths.len());
    let mut turns_observed = 0u64;
    let mut raw_bytes_in = 0u64;
    let mut compacted_bytes_out = 0u64;
    let mut raw_tokens_in = 0u64;
    let mut compacted_tokens_out = 0u64;
    let mut replay_tokens_saved = 0u64;
    let mut threats_blocked = 0u64;
    let mut bloat_lines_stripped = 0u64;
    let mut loop_echoes_collapsed = 0u64;
    let mut chain_input = String::new();

    for path in shard_paths {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("shard-unknown.json")
            .to_string();

        let parsed = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<WireShard>(&raw).ok());

        match parsed {
            Some(shard) => {
                let valid = shard.verify_integrity();
                if !valid {
                    tampered_shards.push(file_name.clone());
                } else {
                    turns_observed = turns_observed.saturating_add(shard.turns_observed);
                    raw_bytes_in = raw_bytes_in.saturating_add(shard.raw_bytes_in);
                    compacted_bytes_out =
                        compacted_bytes_out.saturating_add(shard.compacted_bytes_out);
                    raw_tokens_in = raw_tokens_in.saturating_add(shard.raw_tokens_in);
                    compacted_tokens_out =
                        compacted_tokens_out.saturating_add(shard.compacted_tokens_out);
                    replay_tokens_saved =
                        replay_tokens_saved.saturating_add(shard.replay_tokens_saved);
                    threats_blocked = threats_blocked.saturating_add(shard.threats_blocked);
                    bloat_lines_stripped =
                        bloat_lines_stripped.saturating_add(shard.bloat_lines_stripped);
                    loop_echoes_collapsed =
                        loop_echoes_collapsed.saturating_add(shard.loop_echoes_collapsed);
                }
                chain_input.push_str(&format!("|{file_name}:{}:{}", shard.sha256_receipt, valid));
                shards.push(ShardBreakdown {
                    file_name,
                    pid: shard.pid,
                    boot_ms: shard.boot_ms,
                    server_label: shard.server_label,
                    turns_observed: shard.turns_observed,
                    raw_bytes_in: shard.raw_bytes_in,
                    compacted_bytes_out: shard.compacted_bytes_out,
                    raw_tokens_in: shard.raw_tokens_in,
                    compacted_tokens_out: shard.compacted_tokens_out,
                    replay_tokens_saved: shard.replay_tokens_saved,
                    threats_blocked: shard.threats_blocked,
                    sha256_receipt: shard.sha256_receipt,
                    verified: valid,
                });
            }
            None => {
                tampered_shards.push(file_name.clone());
                chain_input.push_str(&format!("|{file_name}:corrupt:false"));
                shards.push(ShardBreakdown {
                    file_name,
                    pid: 0,
                    boot_ms: 0,
                    server_label: "corrupt".to_string(),
                    turns_observed: 0,
                    raw_bytes_in: 0,
                    compacted_bytes_out: 0,
                    raw_tokens_in: 0,
                    compacted_tokens_out: 0,
                    replay_tokens_saved: 0,
                    threats_blocked: 0,
                    sha256_receipt: "invalid-json".to_string(),
                    verified: false,
                });
            }
        }
    }

    let verified = tampered_shards.is_empty();
    let direct_saved_tokens = raw_tokens_in.saturating_sub(compacted_tokens_out);
    let replay_saved_tokens = replay_tokens_saved;
    let total_session_saved_tokens = direct_saved_tokens.saturating_add(replay_saved_tokens);
    let bytes_saved = raw_bytes_in.saturating_sub(compacted_bytes_out);
    let reduction_percent = if raw_bytes_in > 0 {
        (bytes_saved as f64 * 100.0) / (raw_bytes_in as f64)
    } else {
        0.0
    };
    let effective_quota_multiplier = compute_quota_multiplier(raw_tokens_in, compacted_tokens_out);
    let (api_cost_avoided_cached_usd, api_cost_avoided_uncached_usd) =
        compute_cost_avoided_usd(direct_saved_tokens, replay_saved_tokens);

    let canonical_rollup = format!(
        "monaa-wire-v1|shards={}|turns={}|raw_b={}|comp_b={}|raw_t={}|comp_t={}|replay_saved={}|blocked={}|verified={}{}",
        shards.len(),
        turns_observed,
        raw_bytes_in,
        compacted_bytes_out,
        raw_tokens_in,
        compacted_tokens_out,
        replay_saved_tokens,
        threats_blocked,
        verified,
        chain_input,
    );
    let worm_receipt = format!("sha256:{}", sha256_hex(canonical_rollup.as_bytes()));

    Ok(RollupReport {
        shards_dir: shards_dir.display().to_string(),
        shard_count: shards.len(),
        verified,
        tampered_shards,
        turns_observed,
        raw_bytes_in,
        compacted_bytes_out,
        raw_tokens_in,
        compacted_tokens_out,
        direct_saved_tokens,
        replay_saved_tokens,
        total_session_saved_tokens,
        threats_blocked,
        bloat_lines_stripped,
        loop_echoes_collapsed,
        reduction_percent,
        effective_quota_multiplier,
        api_cost_avoided_cached_usd,
        api_cost_avoided_uncached_usd,
        worm_receipt,
        shards,
    })
}

/// Clears existing `shard-*.json` files and writes a fresh sealed zero baseline shard.
pub fn reset_shards(shards_dir: &Path, now_ms: u64) -> Result<PathBuf, GuardError> {
    fs::create_dir_all(shards_dir)?;
    for entry in fs::read_dir(shards_dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if path.is_file()
                && name.starts_with("shard-")
                && (name.ends_with(".json") || name.ends_with(".json.tmp"))
            {
                fs::remove_file(&path)?;
            }
        }
    }
    let baseline = WireStats::new(std::process::id(), now_ms, "baseline");
    baseline.flush_atomic(shards_dir, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "monaa_stats_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn estimate_tokens_fast_zero_alloc_and_monotonic() {
        assert_eq!(WireStats::estimate_tokens_fast(b""), 0);
        assert_eq!(WireStats::estimate_tokens_fast(b"a"), 1);
        assert_eq!(WireStats::estimate_tokens_fast(b"abcd"), 1);
        assert_eq!(WireStats::estimate_tokens_fast(b"abcde"), 2);
        let raw = vec![b'x'; 4000];
        let comp = vec![b'x'; 1528];
        assert!(WireStats::estimate_tokens_fast(&raw) > WireStats::estimate_tokens_fast(&comp));
    }

    #[test]
    fn remaining_horizon_scales_quadratically_and_verifies_worm_digest() {
        let dir = temp_dir("horizon");
        let stats = WireStats::new(4242, 1_796_000_000_000, "@modelcontextprotocol/server-fs")
            .with_horizon(10);
        assert_eq!(stats.remaining_replays(1), 10);
        assert_eq!(stats.remaining_replays(10), 1);
        assert_eq!(stats.remaining_replays(15), 1);

        let raw = vec![b'r'; 400]; // 100 tok
        let comp = vec![b'c'; 160]; // 40 tok -> delta = 60 tok
        stats.record_turn_payload(&raw, &comp, 12, 2); // turn 1 -> 60 * 10 = 600
        stats.record_turn_payload(&raw, &comp, 12, 2); // turn 2 -> 60 * 9 = 540
        stats.record_block();

        let snap = stats.snapshot(1_796_000_005_000);
        assert_eq!(snap.turns_observed, 2);
        assert_eq!(snap.replay_tokens_saved, 1140);
        assert_eq!(snap.threats_blocked, 1);
        assert!(snap.verify_integrity());

        let path = stats.flush_atomic(&dir, 1_796_000_005_000);
        assert!(path.is_ok());

        let rollup = verify_and_rollup(&dir);
        assert!(rollup
            .as_ref()
            .is_ok_and(|r| r.verified && r.turns_observed == 2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_and_rollup_detects_tampering() {
        let dir = temp_dir("tamper");
        let reset_res = reset_shards(&dir, 1_796_000_000_000);
        assert!(reset_res.is_ok());
        if let Ok(path) = reset_res {
            let raw = fs::read_to_string(&path).unwrap_or_default();
            let tampered = raw.replace("\"turns_observed\": 0", "\"turns_observed\": 999");
            let _ = fs::write(&path, tampered);
        }
        let rollup = verify_and_rollup(&dir);
        assert!(rollup.is_ok_and(|r| !r.verified && r.tampered_shards.len() == 1));
        let _ = fs::remove_dir_all(&dir);
    }
}
