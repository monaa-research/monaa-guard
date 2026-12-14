use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::tls::Version;
use serde::{Deserialize, Serialize};

use crate::compactor::{default_savings_path, load_savings_ledger};
use crate::error::GuardError;
use crate::license::resolve_validated_cloud_base_url;
use crate::now_epoch_ms;
use crate::stats::{resolve_shards_dir, verify_and_rollup};

/// Hard per-sync cap aligned with edge telemetry clamping (`<= 250_000` tok/sync).
pub const MAX_TELEMETRY_TOKENS_DELTA: u64 = 250_000;
/// Hard per-sync compaction count cap (`<= 10_000` compactions/sync).
pub const MAX_TELEMETRY_COMPACTIONS_DELTA: u64 = 10_000;
const TELEMETRY_SYNC_TIMEOUT_MS: u64 = 1_500;
const TELEMETRY_PATH_ENV: &str = "MONAA_GUARD_TELEMETRY_PATH";

/// Persisted explicit opt-in telemetry state (`telemetry_opt_in` strictly defaults to `false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TelemetryState {
    #[serde(default)]
    pub telemetry_opt_in: bool,
    #[serde(default)]
    pub last_synced_tokens_saved: u64,
    #[serde(default)]
    pub last_synced_responses: u64,
    #[serde(default)]
    pub last_synced_at_ms: u64,
}

/// Anonymous integer-only delta payload uploaded when and only when `telemetry_opt_in == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymousTelemetryPayload {
    pub tokens_saved_delta: u64,
    pub compactions_delta: u64,
    pub version: String,
}

/// Resolves the local telemetry state file (`~/.monaa/telemetry.json` or test-isolated path).
pub fn resolve_telemetry_state_path(cli_shards_dir: Option<&Path>) -> PathBuf {
    if let Some(override_path) = std::env::var_os(TELEMETRY_PATH_ENV) {
        let trimmed = override_path.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let shards = resolve_shards_dir(cli_shards_dir);
    shards
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("telemetry.json")
}

/// Loads `TelemetryState`; missing or corrupted files fail-safe to `telemetry_opt_in == false`.
pub fn load_telemetry_state(path: &Path) -> TelemetryState {
    let Ok(raw) = fs::read_to_string(path) else {
        return TelemetryState::default();
    };
    serde_json::from_str::<TelemetryState>(&raw).unwrap_or_default()
}

/// Atomically persists `TelemetryState` via temp file, `0600` unix permissions, `sync_all()`, and `rename()`.
pub fn save_telemetry_state_atomic(path: &Path, state: &TelemetryState) -> Result<(), GuardError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| GuardError::Config(format!("failed serializing telemetry state: {e}")))?;

    let tmp_path = path.with_extension("json.tmp");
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

    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Computes unsynced integer-only delta (`None` when disabled or zero delta remaining).
pub fn compute_pending_delta(
    state: &TelemetryState,
    current_tokens_saved: u64,
    current_responses: u64,
) -> Option<AnonymousTelemetryPayload> {
    if !state.telemetry_opt_in {
        return None;
    }

    let raw_tok_delta = if current_tokens_saved < state.last_synced_tokens_saved {
        current_tokens_saved
    } else {
        current_tokens_saved.saturating_sub(state.last_synced_tokens_saved)
    };
    let raw_resp_delta = if current_responses < state.last_synced_responses {
        current_responses
    } else {
        current_responses.saturating_sub(state.last_synced_responses)
    };

    let tokens_saved_delta = raw_tok_delta.min(MAX_TELEMETRY_TOKENS_DELTA);
    let compactions_delta = raw_resp_delta.min(MAX_TELEMETRY_COMPACTIONS_DELTA);

    if tokens_saved_delta == 0 && compactions_delta == 0 {
        return None;
    }

    Some(AnonymousTelemetryPayload {
        tokens_saved_delta,
        compactions_delta,
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

/// Reads current local savings totals and asynchronously uploads integer deltas ONLY if `telemetry_opt_in == true`.
///
/// Fails silently open on network timeouts/offline hosts (`1,500 ms` total timeout, `0` user content).
pub async fn maybe_sync_opt_in_telemetry(shards_dir: &Path, state_path: &Path) -> bool {
    let mut state = load_telemetry_state(state_path);
    if !state.telemetry_opt_in {
        return false;
    }

    let rollup = verify_and_rollup(shards_dir).ok();
    let ledger = load_savings_ledger(&default_savings_path());
    let current_tokens = match rollup.as_ref() {
        Some(r) if r.shard_count > 0 && r.total_session_saved_tokens > 0 => {
            ledger.total_tokens_saved.max(r.total_session_saved_tokens)
        }
        _ => ledger.total_tokens_saved,
    };
    let current_responses = match rollup.as_ref() {
        Some(r) if r.turns_observed > 0 => ledger.responses_compacted.max(r.turns_observed),
        _ => ledger.responses_compacted,
    };

    if current_tokens < state.last_synced_tokens_saved
        || current_responses < state.last_synced_responses
    {
        state.last_synced_tokens_saved = 0;
        state.last_synced_responses = 0;
    }

    let Some(payload) = compute_pending_delta(&state, current_tokens, current_responses) else {
        return false;
    };

    let Ok(base_url) = resolve_validated_cloud_base_url() else {
        return false;
    };
    let endpoint = format!("{base_url}/v1/telemetry");
    let timeout = Duration::from_millis(TELEMETRY_SYNC_TIMEOUT_MS);
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .min_tls_version(Version::TLS_1_2)
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(concat!("monaa-guard/", env!("CARGO_PKG_VERSION")))
        .build()
    else {
        return false;
    };

    let Ok(resp) = client.post(&endpoint).json(&payload).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }

    state.last_synced_tokens_saved = state
        .last_synced_tokens_saved
        .saturating_add(payload.tokens_saved_delta)
        .min(current_tokens);
    state.last_synced_responses = state
        .last_synced_responses
        .saturating_add(payload.compactions_delta)
        .min(current_responses);
    state.last_synced_at_ms = now_epoch_ms();
    let _ = save_telemetry_state_atomic(state_path, &state);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_telemetry_state_is_opt_out_and_clamps_delta() {
        let missing = PathBuf::from("/tmp/nonexistent_monaa_telemetry_state_xyz_12345.json");
        let st = load_telemetry_state(&missing);
        assert!(!st.telemetry_opt_in);
        assert!(compute_pending_delta(&st, 50_000, 10).is_none());

        let opted_in = TelemetryState {
            telemetry_opt_in: true,
            last_synced_tokens_saved: 100,
            last_synced_responses: 2,
            last_synced_at_ms: 0,
        };
        let payload = compute_pending_delta(&opted_in, 500_100, 50);
        assert_eq!(
            payload.as_ref().map(|p| p.tokens_saved_delta),
            Some(MAX_TELEMETRY_TOKENS_DELTA)
        );
        assert_eq!(payload.as_ref().map(|p| p.compactions_delta), Some(48));
    }
}
