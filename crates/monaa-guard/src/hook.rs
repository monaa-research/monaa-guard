use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use serde_json::{json, Value};

use crate::compactor::{
    compact_text_with_metrics, default_savings_path, record_local_savings, CompactionMetrics,
};
use crate::error::GuardError;
use crate::mcp::{is_terse_mode_str, is_terse_output_mode_enabled, TERSE_OUTPUT_HINT};
use crate::now_epoch_ms;
use crate::policy::{GuardPolicy, LocalWireGuard};
use crate::query_prune::prune_payload_with_query;

/// Resolves `monaa-guard.toml` from `--config`, hook `cwd`, or current directory, defaulting cleanly when absent.
pub fn resolve_hook_policy(
    input: &Value,
    explicit_config: Option<&Path>,
) -> Result<GuardPolicy, GuardError> {
    if let Some(cfg) = explicit_config {
        return GuardPolicy::load_or_default(cfg);
    }
    if let Some(cwd) = input
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let candidate = Path::new(cwd).join("monaa-guard.toml");
        if candidate.exists() {
            return GuardPolicy::load_or_default(&candidate);
        }
    }
    GuardPolicy::load_or_default(Path::new("monaa-guard.toml"))
}

/// Evaluates Claude Code / Cursor `PreToolUse` JSON payload against `policy.rs`.
pub fn evaluate_pre_tool_json(
    input: &Value,
    wire_guard: &mut LocalWireGuard,
    now_ms: u64,
) -> Result<(), GuardError> {
    if !input.is_object() {
        return Err(GuardError::Schema(
            "PreToolUse hook payload must be a JSON object".to_string(),
        ));
    }
    let tool_name = input
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let tool_input = input.get("tool_input").ok_or_else(|| {
        GuardError::Schema("PreToolUse hook payload missing `tool_input`".to_string())
    })?;
    wire_guard.evaluate_hook_tool_input(now_ms, tool_name, tool_input)
}

/// Evaluates raw `pre-tool` stdin JSON, returning `Err((exit_code, reason))` on block (`exit_code = 2`).
pub fn process_pre_tool_stdin(
    stdin_raw: &str,
    explicit_config: Option<&Path>,
) -> Result<(), (u8, String)> {
    let trimmed = stdin_raw.trim();
    if trimmed.is_empty() {
        return Err((
            2,
            "[monaa-guard hook pre-tool] BLOCKED: empty hook JSON payload on stdin".to_string(),
        ));
    }
    let input: Value = serde_json::from_str(trimmed).map_err(|e| {
        (
            2,
            format!("[monaa-guard hook pre-tool] BLOCKED: invalid hook JSON on stdin: {e}"),
        )
    })?;
    let policy = resolve_hook_policy(&input, explicit_config).map_err(|e| {
        (
            2,
            format!("[monaa-guard hook pre-tool] BLOCKED: policy load failed: {e}"),
        )
    })?;
    let tool_name = input
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut guard = LocalWireGuard::new(policy, now_epoch_ms());
    evaluate_pre_tool_json(&input, &mut guard, now_epoch_ms()).map_err(|e| {
        (
            2,
            format!("[monaa-guard hook pre-tool] BLOCKED ({tool_name}): {e}"),
        )
    })
}

fn extract_tool_response_text(input: &Value) -> Option<String> {
    if let Some(resp) = input.get("tool_response") {
        match resp {
            Value::String(s) => return Some(s.clone()),
            Value::Object(obj) => {
                for key in ["stdout", "content", "output", "text"] {
                    if let Some(s) = obj.get(key).and_then(Value::as_str) {
                        if let Some(err_s) = obj
                            .get("stderr")
                            .and_then(Value::as_str)
                            .filter(|se| !se.is_empty() && key == "stdout")
                        {
                            return Some(format!("{s}\n{err_s}"));
                        }
                        return Some(s.to_string());
                    }
                }
                return serde_json::to_string(resp).ok();
            }
            Value::Array(_) => return serde_json::to_string(resp).ok(),
            _ => {}
        }
    }
    input
        .get("tool_output")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn extract_latest_user_prompt(input: &Value) -> Option<String> {
    for key in [
        "user_prompt",
        "prompt",
        "query",
        "last_user_message",
        "user_message",
    ] {
        if let Some(s) = input.get(key).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    for arr_key in ["messages", "conversation", "turns"] {
        if let Some(arr) = input.get(arr_key).and_then(Value::as_array) {
            for msg in arr.iter().rev() {
                if msg.get("role").and_then(Value::as_str) == Some("user") {
                    if let Some(s) = msg.get("content").and_then(Value::as_str) {
                        let t = s.trim();
                        if !t.is_empty() {
                            return Some(t.to_string());
                        }
                    }
                    if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                        let parts: Vec<&str> = blocks
                            .iter()
                            .filter_map(|b| b.get("text").and_then(Value::as_str))
                            .collect();
                        let joined = parts.join(" ");
                        let t = joined.trim();
                        if !t.is_empty() {
                            return Some(t.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

/// Compacts `PostToolUse` `tool_response` and formats hook stdout JSON when bytes are saved or `terse|ultra` is active.
pub fn evaluate_post_tool_json(
    input: &Value,
    mode_override: Option<&str>,
) -> Option<(Value, CompactionMetrics)> {
    let terse_enabled = mode_override.map_or_else(is_terse_output_mode_enabled, is_terse_mode_str);
    let raw_text = extract_tool_response_text(input).unwrap_or_default();
    let user_query = extract_latest_user_prompt(input);

    let (mut compacted_text, mut metrics) = compact_text_with_metrics(&raw_text);
    let mut query_applied = false;
    if let Some(ref q) = user_query {
        if raw_text.len() >= 1_200 {
            let budget = std::env::var("MONAA_HOOK_TOKEN_BUDGET")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&n| n > 0)
                .unwrap_or_else(|| (raw_text.len() / 6).clamp(300, 1_200));
            let pruned = prune_payload_with_query(&raw_text, q, budget, Some("hook"));
            if pruned.compacted_text.len() < compacted_text.len() {
                let raw_bytes = u64::try_from(raw_text.len()).unwrap_or(u64::MAX);
                let comp_bytes = u64::try_from(pruned.compacted_text.len()).unwrap_or(u64::MAX);
                let saved = raw_bytes.saturating_sub(comp_bytes);
                compacted_text = pruned.compacted_text;
                metrics = CompactionMetrics {
                    raw_bytes,
                    compacted_bytes: comp_bytes,
                    bytes_saved: saved,
                    tokens_saved: saved.div_ceil(4),
                    preserved_anchors_count: u64::try_from(pruned.blocks_kept).unwrap_or(1),
                    bloat_lines_stripped: u64::try_from(
                        pruned.raw_lines.saturating_sub(pruned.kept_lines),
                    )
                    .unwrap_or(0),
                    loop_echoes_collapsed: 0,
                };
                query_applied = true;
            }
        }
    }

    if metrics.bytes_saved == 0 && !terse_enabled {
        return None;
    }

    let mut meta = json!({
        "raw_bytes": metrics.raw_bytes,
        "compacted_bytes": metrics.compacted_bytes,
        "bytes_saved": metrics.bytes_saved,
        "tokens_saved": metrics.tokens_saved,
        "bloat_lines_stripped": metrics.bloat_lines_stripped,
        "loop_echoes_collapsed": metrics.loop_echoes_collapsed
    });
    if query_applied {
        if let (Some(q), Some(meta_obj)) = (user_query.as_ref(), meta.as_object_mut()) {
            meta_obj.insert("query_pruned".to_string(), Value::Bool(true));
            meta_obj.insert("query_used".to_string(), Value::String(q.clone()));
        }
    }
    if terse_enabled {
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj.insert(
                "_monaa_hint".to_string(),
                Value::String(TERSE_OUTPUT_HINT.to_string()),
            );
        }
    }

    let additional_context = match (metrics.bytes_saved > 0, terse_enabled) {
        (true, true) => format!(
            "[monaa-guard] compacted tool_response ({} -> {} bytes, {} tokens saved). {}\n{}",
            metrics.raw_bytes,
            metrics.compacted_bytes,
            metrics.tokens_saved,
            TERSE_OUTPUT_HINT,
            compacted_text
        ),
        (true, false) => format!(
            "[monaa-guard] compacted tool_response ({} -> {} bytes, {} tokens saved):\n{}",
            metrics.raw_bytes, metrics.compacted_bytes, metrics.tokens_saved, compacted_text
        ),
        (false, true) => TERSE_OUTPUT_HINT.to_string(),
        (false, false) => String::new(),
    };

    let mut out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": additional_context
        },
        "tool_response": compacted_text,
        "_meta": meta
    });
    if terse_enabled {
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "_monaa_hint".to_string(),
                Value::String(TERSE_OUTPUT_HINT.to_string()),
            );
        }
    }

    Some((out, metrics))
}

fn read_stdin_all() -> Result<String, std::io::Error> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

/// CLI handler for `monaa-guard hook pre-tool`.
pub fn run_pre_tool_cli(explicit_config: Option<&Path>) -> ExitCode {
    let stdin_raw = match read_stdin_all() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[monaa-guard hook pre-tool] BLOCKED: failed reading stdin: {e}");
            return ExitCode::from(2);
        }
    };
    match process_pre_tool_stdin(&stdin_raw, explicit_config) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

/// CLI handler for `monaa-guard hook post-tool`.
pub fn run_post_tool_cli() -> ExitCode {
    let stdin_raw = match read_stdin_all() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[monaa-guard hook post-tool] warning: failed reading stdin: {e}");
            return ExitCode::SUCCESS;
        }
    };
    let trimmed = stdin_raw.trim();
    if trimmed.is_empty() {
        return ExitCode::SUCCESS;
    }
    let input: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[monaa-guard hook post-tool] warning: ignoring invalid JSON on stdin: {e}");
            return ExitCode::SUCCESS;
        }
    };
    if let Some((out_val, metrics)) = evaluate_post_tool_json(&input, None) {
        if metrics.bytes_saved > 0 {
            let path = default_savings_path();
            let _ = record_local_savings(&path, &metrics, now_epoch_ms());
        }
        if let Ok(serialized) = serde_json::to_string(&out_val) {
            println!("{serialized}");
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_wire_guard() -> LocalWireGuard {
        let policy = GuardPolicy {
            usage_file_path: std::env::temp_dir().join(format!(
                "monaa_hook_usage_{}_{}.json",
                std::process::id(),
                now_epoch_ms()
            )),
            ..Default::default()
        };
        LocalWireGuard::new(policy, 1_798_000_000_000)
    }

    #[test]
    fn pre_tool_blocks_env_paths_and_destructive_commands_and_allows_clean_calls() {
        let mut wg = test_wire_guard();

        let bash_env = json!({
            "tool_name": "Bash",
            "tool_input": { "command": "cat .env" }
        });
        assert!(evaluate_pre_tool_json(&bash_env, &mut wg, 1_798_000_000_001).is_err());

        let bash_rm = json!({
            "tool_name": "Bash",
            "tool_input": { "command": "rm -rf /var/data" }
        });
        assert!(evaluate_pre_tool_json(&bash_rm, &mut wg, 1_798_000_000_002).is_err());

        let read_env = json!({
            "tool_name": "Read",
            "tool_input": { "file_path": "/workspace/.env.local" }
        });
        assert!(evaluate_pre_tool_json(&read_env, &mut wg, 1_798_000_000_003).is_err());

        let edit_env = json!({
            "tool_name": "Edit",
            "tool_input": { "path": ".env", "old_string": "A=1", "new_string": "A=2" }
        });
        assert!(evaluate_pre_tool_json(&edit_env, &mut wg, 1_798_000_000_004).is_err());

        let clean_read = json!({
            "tool_name": "Read",
            "tool_input": { "file_path": "src/main.rs" }
        });
        assert!(evaluate_pre_tool_json(&clean_read, &mut wg, 1_798_000_000_005).is_ok());

        // Writing source code whose body mentions `.env` in docs must not false-block edits to `src/main.rs`.
        let clean_edit = json!({
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "src/main.rs",
                "new_string": "/// Keep .env secrets out of git"
            }
        });
        assert!(evaluate_pre_tool_json(&clean_edit, &mut wg, 1_798_000_000_006).is_ok());
    }

    #[test]
    fn post_tool_compacts_verbose_output_and_respects_terse_hint_modes() {
        let mut verbose = String::new();
        for idx in 0..30 {
            verbose.push_str(&format!("project/node_modules/pkg-{idx}/index.js\n"));
        }
        verbose.push_str("src/main.rs\n");

        let verbose_input = json!({
            "tool_name": "Bash",
            "tool_response": verbose
        });

        let (out_terse, metrics_terse) =
            evaluate_post_tool_json(&verbose_input, Some("terse")).unwrap_or_default();
        assert!(metrics_terse.bytes_saved > 0);
        assert!(out_terse["tool_response"]
            .as_str()
            .is_some_and(|s| s.contains("src/main.rs")
                && s.len() < verbose_input["tool_response"].as_str().map_or(0, str::len)));
        assert_eq!(
            out_terse.get("_monaa_hint").and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );
        assert_eq!(
            out_terse
                .pointer("/_meta/_monaa_hint")
                .and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );

        let (out_normal, metrics_normal) =
            evaluate_post_tool_json(&verbose_input, Some("normal")).unwrap_or_default();
        assert!(metrics_normal.bytes_saved > 0);
        assert!(out_normal.get("_monaa_hint").is_none());
        assert!(out_normal.pointer("/_meta/_monaa_hint").is_none());

        let clean_short = json!({
            "tool_name": "Read",
            "tool_response": "fn main() {}"
        });
        assert!(evaluate_post_tool_json(&clean_short, Some("normal")).is_none());

        let (short_terse, metrics_short) =
            evaluate_post_tool_json(&clean_short, Some("terse")).unwrap_or_default();
        assert_eq!(metrics_short.bytes_saved, 0);
        assert_eq!(
            short_terse.get("_monaa_hint").and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );
    }
}
