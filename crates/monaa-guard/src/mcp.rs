use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::cloud_shim::{
    CloudGuardAction, CloudGuardClient, CloudVerifyResponse, MetadataOnlyVerifyRequest,
};
use crate::compactor::{
    compact_text_with_metrics, default_savings_path, format_trial_reminder_notification,
    load_savings_ledger, record_local_savings, render_savings_receipt, CompactionMetrics,
};
use crate::doctor::run_doctor_check;
use crate::error::GuardError;
use crate::history::{evict_session_history, Turn, DEFAULT_KEEP_RECENT};
use crate::license::resolve_cloud_base_url;
use crate::now_epoch_ms;
use crate::policy::{
    extract_sanitized_financial_metadata, is_financial_mcp_tool, GuardPolicy, LocalWireGuard,
};
use crate::router::classify_effort;
use crate::stats::{
    compute_cost_avoided_usd, compute_quota_multiplier, derive_server_label, resolve_shards_dir,
    verify_and_rollup, WireStats,
};

#[derive(Debug, Clone, Default)]
pub struct McpHeaders {
    pub mcp_method: Option<String>,
    pub mcp_name: Option<String>,
    pub origin: Option<String>,
    pub traceparent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcErrorPayload {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ClientShimState {
    pub session_id: String,
    pub wire_guard: LocalWireGuard,
    pub cloud: Option<CloudGuardClient>,
    pub msg_counter: u64,
    pub pending_notifications: Vec<Value>,
    pub savings_path_override: Option<PathBuf>,
}

impl ClientShimState {
    pub fn active_daily_cap(&self, now_ms: u64) -> u32 {
        self.wire_guard.active_daily_cap(now_ms)
    }

    pub fn push_trial_reminder_from_cloud(&mut self, resp: &CloudVerifyResponse) {
        let Some(stage) = resp.trial_reminder_stage.as_deref() else {
            return;
        };
        let path = self
            .savings_path_override
            .clone()
            .unwrap_or_else(default_savings_path);
        let ledger = load_savings_ledger(&path);
        if let Some((card, notification)) =
            format_trial_reminder_notification(stage, resp.trial_remaining_ms, &ledger)
        {
            eprintln!("[monaa-guard]\n{card}");
            self.pending_notifications.push(notification);
        }
    }
}

/// Validates W3C Trace Context v1 `00-<32hex>-<16hex>-<2hex>` in O(1) without regex allocation.
pub fn validate_w3c_traceparent(tp: &str) -> bool {
    let bytes = tp.trim().as_bytes();
    if bytes.len() != 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return false;
    }
    if &bytes[0..2] != b"00" {
        return false;
    }
    let trace_id = &bytes[3..35];
    let parent_id = &bytes[36..52];
    let flags = &bytes[53..55];

    let all_lower_hex = |slice: &[u8]| {
        slice
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    };
    let any_nonzero = |slice: &[u8]| slice.iter().any(|&b| b != b'0');

    all_lower_hex(trace_id)
        && any_nonzero(trace_id)
        && all_lower_hex(parent_id)
        && any_nonzero(parent_id)
        && all_lower_hex(flags)
}

fn synthesize_traceparent(now_ms: u64, seq: u64) -> String {
    let digest = Sha256::digest(format!("monaa-guard-trace:{now_ms}:{seq}").as_bytes());
    let mut trace_hex = hex::encode(&digest[0..16]);
    let mut span_hex = hex::encode(&digest[16..24]);
    if trace_hex.chars().all(|c| c == '0') {
        trace_hex = "0123456789abcdef0123456789abcdef".to_string();
    }
    if span_hex.chars().all(|c| c == '0') {
        span_hex = "1122334455667788".to_string();
    }
    format!("00-{trace_hex}-{span_hex}-01")
}

/// Enforces open-standard MCP 2026-07-28 wire checks & forwards metadata-only hashes to cloud when Pro cert is present.
pub async fn inspect_outbound_request(
    state: &mut ClientShimState,
    headers: &McpHeaders,
    body: &mut Value,
    now_ms: u64,
) -> Result<(), GuardError> {
    let origin = headers
        .origin
        .as_deref()
        .or_else(|| body.pointer("/params/_meta/origin").and_then(Value::as_str));
    state.wire_guard.validate_origin(origin)?;

    let method = body
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| GuardError::Schema("JSON-RPC request missing method".to_string()))?
        .to_string();

    let meta_method = body
        .pointer("/params/_meta/mcp_method")
        .and_then(Value::as_str)
        .map(str::trim);
    if let Some(expected_method) = headers.mcp_method.as_deref().map(str::trim).or(meta_method) {
        if expected_method != method {
            return Err(GuardError::MethodMismatch(format!(
                "Mcp-Method `{expected_method}` does not match body method `{method}`"
            )));
        }
    }

    if method == "tools/call" {
        let tool_name = body
            .pointer("/params/name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| GuardError::Schema("tools/call missing params.name".to_string()))?
            .to_string();

        let meta_name = body
            .pointer("/params/_meta/mcp_name")
            .and_then(Value::as_str)
            .map(str::trim);
        if let Some(expected_name) = headers.mcp_name.as_deref().map(str::trim).or(meta_name) {
            if expected_name != tool_name {
                return Err(GuardError::MethodMismatch(format!(
                    "Mcp-Name `{expected_name}` does not match params.name `{tool_name}`"
                )));
            }
        }

        let args = body
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));

        if let Some(params) = body.get("params") {
            state.wire_guard.scan_params_self_protection(params, 0)?;
        }

        // Local wire checks always run cleanly first (self-protection + dangerous patterns)
        let enforce_local_cap = state.cloud.is_none();
        state
            .wire_guard
            .evaluate_local_wire(now_ms, &tool_name, &args, enforce_local_cap)?;

        let financial_metadata = extract_sanitized_financial_metadata(&tool_name, &args);
        let is_financial = financial_metadata.is_some() || is_financial_mcp_tool(&tool_name);

        // When MONAA_LICENSE_CERT is configured, forward strictly metadata (tool_name + SHA-256 args hash + sanitized balance metadata ONLY!)
        if let Some(cloud_client) = state.cloud.clone() {
            let meta_req = MetadataOnlyVerifyRequest {
                session_id: state.session_id.clone(),
                action: CloudGuardAction::ToolsCall,
                tools_list: None,
                tool_name: Some(tool_name),
                args_sha256: Some(CloudGuardClient::hash_args_metadata(&args)),
                financial_metadata,
            };
            match cloud_client.canonicalize_and_verify(meta_req).await {
                Ok(resp) => {
                    state.push_trial_reminder_from_cloud(&resp);
                }
                Err(GuardError::AccountCapExceeded(reason)) => {
                    return Err(GuardError::AccountCapExceeded(reason));
                }
                Err(GuardError::CloudRugPull(reason)) => {
                    return Err(GuardError::CloudRugPull(reason));
                }
                Err(GuardError::License(msg)) => {
                    if is_financial {
                        return Err(GuardError::AccountCapExceeded(msg));
                    }
                    eprintln!(
                        "[monaa-guard] 7-day cloud trial inactive ({msg}); continuing on 100% unlimited free local compactor & 27 us wire shield. {}",
                        crate::license::UPGRADE_CTA_MESSAGE
                    );
                }
                Err(err) => return Err(err),
            }
        } else if is_financial {
            return Err(GuardError::AccountCapExceeded(
                "Financial/exchange MCP calls require cloud $5,000 multi-asset cap verification via MONAA_LICENSE_CERT; accounts >$5,000 use https://monaa.dev".to_string(),
            ));
        }
    }

    let existing_tp = headers.traceparent.clone().or_else(|| {
        body.pointer("/params/_meta/traceparent")
            .and_then(Value::as_str)
            .map(str::to_string)
    });

    let valid_tp = match existing_tp {
        Some(tp) => {
            if !validate_w3c_traceparent(&tp) {
                return Err(GuardError::TraceInvalid(format!(
                    "malformed W3C traceparent `{tp}`"
                )));
            }
            tp
        }
        None => {
            state.msg_counter = state.msg_counter.saturating_add(1);
            synthesize_traceparent(now_ms, state.msg_counter)
        }
    };

    if let Some(root_obj) = body.as_object_mut() {
        let params_entry = root_obj
            .entry("params")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(params_obj) = params_entry.as_object_mut() {
            let meta_entry = params_obj
                .entry("_meta")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(meta_obj) = meta_entry.as_object_mut() {
                meta_obj.insert("traceparent".to_string(), Value::String(valid_tp));
            }
        }
    }

    Ok(())
}

pub const TERSE_OUTPUT_HINT: &str = "terse: preserve code/errors/numbers; omit filler";

pub fn is_terse_mode_str(val: &str) -> bool {
    matches!(val.trim().to_ascii_lowercase().as_str(), "terse" | "ultra")
}

pub fn is_terse_output_mode_enabled() -> bool {
    std::env::var("MONAA_OUTPUT_MODE")
        .ok()
        .is_some_and(|v| is_terse_mode_str(&v))
}

fn maybe_attach_terse_hint(result: &mut Value, mode_override: Option<&str>) {
    if result.get("isError") == Some(&Value::Bool(true)) {
        return;
    }
    let enabled = mode_override.map_or_else(is_terse_output_mode_enabled, is_terse_mode_str);
    if enabled {
        if let Some(obj) = result.as_object_mut() {
            let meta_entry = obj
                .entry("_meta")
                .or_insert_with(|| Value::Object(Map::new()));
            if meta_entry.is_null() {
                *meta_entry = Value::Object(Map::new());
            }
            if let Some(meta_obj) = meta_entry.as_object_mut() {
                meta_obj.insert(
                    "_monaa_hint".to_string(),
                    Value::String(TERSE_OUTPUT_HINT.to_string()),
                );
            }
        }
    }
}

fn attach_terse_hint_to_tool_response(resp: &mut Value, mode_override: Option<&str>) {
    if let Some(res) = resp.get_mut("result") {
        maybe_attach_terse_hint(res, mode_override);
    }
}

fn is_successful_upstream_tool_result(res: &Value) -> bool {
    let Some(obj) = res.as_object() else {
        return false;
    };
    if obj.is_empty() || obj.get("isError") == Some(&Value::Bool(true)) {
        return false;
    }
    if obj.contains_key("content") {
        return true;
    }
    !obj.contains_key("tools")
        && !obj.contains_key("protocolVersion")
        && !obj.contains_key("serverInfo")
        && !obj.contains_key("resources")
        && !obj.contains_key("resourceTemplates")
        && !obj.contains_key("prompts")
}

fn apply_upstream_terse_hint(body: &mut Value, mode_override: Option<&str>) {
    if let Some(res) = body.get_mut("result") {
        if is_successful_upstream_tool_result(res) {
            maybe_attach_terse_hint(res, mode_override);
        }
    }
}

/// Compacts verbose upstream responses locally (`0` cloud calls) and, for `tools/list`, forwards tool schema metadata to closed-source cloud when Pro/Trial cert is configured.
pub async fn inspect_upstream_response(
    state: &mut ClientShimState,
    body: &mut Value,
) -> Result<(), GuardError> {
    let _ = inspect_upstream_response_with_metrics(state, body).await?;
    Ok(())
}

async fn inspect_upstream_response_with_metrics(
    state: &mut ClientShimState,
    body: &mut Value,
) -> Result<CompactionMetrics, GuardError> {
    let compact_metrics = crate::compactor::compact_upstream_response(body);
    apply_upstream_terse_hint(body, None);
    if compact_metrics.raw_bytes > 0 {
        let savings_path = state
            .savings_path_override
            .clone()
            .unwrap_or_else(crate::compactor::default_savings_path);
        let _ = crate::compactor::record_local_savings(
            &savings_path,
            &compact_metrics,
            crate::now_epoch_ms(),
        );
    }

    if body.pointer("/result/tools").is_none() && body.get("tools").is_none() {
        return Ok(compact_metrics);
    }

    if let Some(cloud_client) = state.cloud.clone() {
        let meta_req = MetadataOnlyVerifyRequest {
            session_id: state.session_id.clone(),
            action: CloudGuardAction::ToolsList,
            tools_list: Some(body.clone()),
            tool_name: None,
            args_sha256: None,
            financial_metadata: None,
        };
        match cloud_client.canonicalize_and_verify(meta_req).await {
            Ok(resp) => {
                if let Some(canonical_val) = resp.canonical_tools_json.clone() {
                    *body = canonical_val;
                }
                state.push_trial_reminder_from_cloud(&resp);
                if resp.renewal_warning && resp.trial_reminder_stage.is_none() {
                    eprintln!(
                        "[monaa-guard] renewal reminder: {} (manual top-up within 5 days)",
                        resp.renewal_url.clone().unwrap_or_default()
                    );
                }
            }
            Err(GuardError::CloudRugPull(reason)) => {
                return Err(GuardError::CloudRugPull(reason));
            }
            Err(GuardError::License(msg)) => {
                eprintln!(
                    "[monaa-guard] cloud M-PrefixLock KV canonicalizer inactive ({msg}); continuing on 100% unlimited free local compactor + stdio. {}",
                    crate::license::UPGRADE_CTA_MESSAGE
                );
            }
            Err(err) => return Err(err),
        }
    }

    Ok(compact_metrics)
}

fn jsonrpc_error_line(id: Value, err: &GuardError) -> String {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": err.rpc_code(),
            "message": err.to_string(),
        }
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}"
            .to_string()
    })
}

/// Formats blocked client MCP calls: Free 12-call cap emits clean MCP `isError: true` upgrade prompt.
pub fn format_blocked_client_response(id: Value, err: &GuardError) -> String {
    if let GuardError::FreeQuotaExceeded(msg) = err {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "isError": true,
                "content": [{
                    "type": "text",
                    "text": msg,
                }]
            }
        });
        serde_json::to_string(&payload).unwrap_or_else(|_| jsonrpc_error_line(Value::Null, err))
    } else {
        jsonrpc_error_line(id, err)
    }
}

/// Thin transparent MCP 2026-07-28 stdio proxy wrapper (`0` stdout pollution; logs strictly to `stderr`).
pub async fn run_stdio_proxy(upstream_cmd: &str, state: ClientShimState) -> Result<(), GuardError> {
    run_stdio_proxy_with_shards(upstream_cmd, state, None).await
}

/// Thin transparent MCP 2026-07-28 stdio proxy wrapper writing lock-free per-PID shards into `shards_dir_override`.
pub async fn run_stdio_proxy_with_shards(
    upstream_cmd: &str,
    state: ClientShimState,
    shards_dir_override: Option<PathBuf>,
) -> Result<(), GuardError> {
    eprintln!("[monaa-guard] starting thin MCP 2026-07-28 stdio client shim");

    let shards_dir = resolve_shards_dir(shards_dir_override.as_deref());
    let wire_stats = Arc::new(WireStats::new(
        std::process::id(),
        now_epoch_ms(),
        derive_server_label(upstream_cmd),
    ));
    let _ = wire_stats.flush_atomic(&shards_dir, now_epoch_ms());

    #[cfg(windows)]
    let mut child_cmd = {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", upstream_cmd]);
        cmd
    };
    #[cfg(not(windows))]
    let mut child_cmd = {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", upstream_cmd]);
        cmd
    };

    let mut child = child_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| GuardError::Config("failed opening child stdin".to_string()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| GuardError::Config("failed opening child stdout".to_string()))?;

    let shared_state = Arc::new(Mutex::new(state));
    let parent_stdout = Arc::new(Mutex::new(tokio::io::stdout()));

    let state_out = Arc::clone(&shared_state);
    let stdout_for_resp = Arc::clone(&parent_stdout);
    let stats_out = Arc::clone(&wire_stats);
    let shards_dir_out = shards_dir.clone();
    let upstream_reader = tokio::spawn(async move {
        let mut lines = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(mut val) => {
                    let mut guard = state_out.lock().await;
                    match inspect_upstream_response_with_metrics(&mut guard, &mut val).await {
                        Ok(compact_metrics) => {
                            let notices: Vec<Value> =
                                std::mem::take(&mut guard.pending_notifications);
                            drop(guard);
                            if let Ok(serialized) = serde_json::to_string(&val) {
                                let comp_slice = if compact_metrics.bytes_saved > 0 {
                                    serialized.as_bytes()
                                } else {
                                    trimmed.as_bytes()
                                };
                                stats_out.record_turn_payload(
                                    trimmed.as_bytes(),
                                    comp_slice,
                                    compact_metrics.bloat_lines_stripped,
                                    compact_metrics.loop_echoes_collapsed,
                                );
                                let _ = stats_out.flush_atomic(&shards_dir_out, now_epoch_ms());

                                let mut out = stdout_for_resp.lock().await;
                                let _ = out.write_all(serialized.as_bytes()).await;
                                let _ = out.write_all(b"\n").await;
                                for notice in notices {
                                    if let Ok(n_str) = serde_json::to_string(&notice) {
                                        let _ = out.write_all(n_str.as_bytes()).await;
                                        let _ = out.write_all(b"\n").await;
                                    }
                                }
                                let _ = out.flush().await;
                            }
                        }
                        Err(err) => {
                            let id = val.get("id").cloned().unwrap_or(Value::Null);
                            eprintln!("[monaa-guard] blocked upstream response: {err}");
                            drop(guard);
                            stats_out.record_block();
                            let _ = stats_out.flush_atomic(&shards_dir_out, now_epoch_ms());
                            let err_line = jsonrpc_error_line(id, &err);
                            let mut out = stdout_for_resp.lock().await;
                            let _ = out.write_all(err_line.as_bytes()).await;
                            let _ = out.write_all(b"\n").await;
                            let _ = out.flush().await;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[monaa-guard] dropped non-JSON upstream stdout line: {e}");
                }
            }
        }
    });

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = stdin_lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[monaa-guard] rejected malformed client JSON-RPC: {e}");
                continue;
            }
        };

        let mut guard = shared_state.lock().await;
        match inspect_outbound_request(&mut guard, &McpHeaders::default(), &mut val, now_epoch_ms())
            .await
        {
            Ok(()) => {
                let notices: Vec<Value> = std::mem::take(&mut guard.pending_notifications);
                drop(guard);
                let serialized = serde_json::to_string(&val)
                    .map_err(|e| GuardError::Schema(format!("re-encode error: {e}")))?;
                child_stdin.write_all(serialized.as_bytes()).await?;
                child_stdin.write_all(b"\n").await?;
                child_stdin.flush().await?;
                if !notices.is_empty() {
                    let mut out = parent_stdout.lock().await;
                    for notice in notices {
                        if let Ok(n_str) = serde_json::to_string(&notice) {
                            let _ = out.write_all(n_str.as_bytes()).await;
                            let _ = out.write_all(b"\n").await;
                        }
                    }
                    let _ = out.flush().await;
                }
            }
            Err(err) => {
                let id = val.get("id").cloned().unwrap_or(Value::Null);
                eprintln!("[monaa-guard] blocked client request: {err}");
                drop(guard);
                wire_stats.record_block();
                let _ = wire_stats.flush_atomic(&shards_dir, now_epoch_ms());
                let err_line = format_blocked_client_response(id, &err);
                let mut out = parent_stdout.lock().await;
                out.write_all(err_line.as_bytes()).await?;
                out.write_all(b"\n").await?;
                out.flush().await?;
            }
        }
    }

    drop(child_stdin);
    let _ = upstream_reader.await;
    let _ = child.wait().await;
    let _ = wire_stats.flush_atomic(&shards_dir, now_epoch_ms());
    Ok(())
}

fn negotiate_protocol_version(params: Option<&Value>) -> &'static str {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match requested {
        "2026-07-28" => "2026-07-28",
        "2025-11-25" => "2025-11-25",
        "2025-06-18" => "2025-06-18",
        "2025-03-26" => "2025-03-26",
        "2024-11-05" => "2024-11-05",
        _ => "2026-07-28",
    }
}

/// Returns full standalone MCP 2026-07-28 tool definitions exposed by `monaa-guard mcp`.
pub fn standalone_mcp_tools() -> Vec<Value> {
    let ro_ann = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    let rw_ledger_ann = json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": false,
        "openWorldHint": false
    });
    vec![
        json!({
            "name": "monaa_check_command_safety",
            "title": "Check Command Safety",
            "description": "Evaluates a candidate tool call (`tool_name`, optional `command`, optional `path`) locally against MONAA wire-firewall policy rules (`.env`, `id_rsa`, `.pem`, `.aws/credentials`, `/etc/shadow`, `rm -rf`, `rm -fr`, `sudo `, `mkfs`, `dd if=`, RE/MITM tools, symlink/path-traversal escapes targeting protected MONAA assets, and JSON depth > 16) without executing the command, reading file contents, making network calls, or incrementing quota counters. Choose this pre-flight gate before running risky shell or filesystem operations; use `monaa_inspect_policy` to read active rule lists and defaults instead of auditing a specific call. Parameters: `tool_name` (required non-empty string, e.g. `bash` or `read_file`), `command` (optional string shell command checked as `cmd`, omitted if unused), and `path` (optional string target file path checked for secrets and escapes, omitted if unused). Read-only and lossless (`readOnlyHint: true`, zero state mutations). Returns `{ allowed (bool), decision (`ALLOW`|`BLOCK`), rpc_code (0 or -32022), tool_name (string), latency_us (u64), reason (string) }` in both `structuredContent` and pretty JSON `content[0].text`, or JSON-RPC `-32602` if `tool_name` is missing/empty.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Required non-empty string identifying the candidate tool being audited (e.g. `bash`, `read_file`, `edit_file`); scanned for restricted names/paths and echoed verbatim in `tool_name`."
                    },
                    "command": {
                        "type": "string",
                        "description": "Optional string shell command scanned before execution against dangerous command patterns (`rm -rf`, `rm -fr`, `sudo `, `mkfs`, `dd if=`), RE/MITM tools, and secret paths (omit when checking only `path`)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional string target path screened against secret patterns (`.env`, `id_rsa`, `.pem`, `.aws/credentials`, `/etc/shadow`) and symlink/traversal escapes without reading disk contents (omit when checking only `command`)."
                    }
                },
                "required": ["tool_name"],
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
        json!({
            "name": "monaa_compact_payload",
            "title": "Compact Payload",
            "description": "Compacts verbose logs, source code, unified diffs, Cargo.lock files, minified JS/base64 blobs, JSON arrays, or scraped HTML locally in memory with deterministic structural passes while enforcing strict non-inflation (`compacted_bytes <= raw_bytes`). Choose this tool to shrink a single noisy string payload; use `monaa_evict_history` to prune older turns across a multi-turn conversation array, or `monaa_savings_report` to read cumulative totals without compacting new input. Lossy on boilerplate only: strips `node_modules/`, `target/debug/`, `target/release/`, `.git/`, `__pycache__/`, `.next/`, and `.venv/` trees, HTML scripts/styles/classes, repeated loop echoes, oversized (>20 KB) function bodies into `[body folded: lines X..Y]`, and oversized (>8 KB) JSON arrays, while preserving 100% of error/warning/traceback lines (`W`/`E`/`F`, `ERROR`, `WARN`, `FATAL`, `PANIC`, `Traceback`, `Exception`, `FAILED`), JSON structure, Python/YAML indentation, and byte-exact text when non-compactable. Parameters: `payload` (required string to compact) and `record_savings` (optional boolean, default `false`: side-effect-free when `false`/omitted; when `true` and `raw_bytes > 0`, persists delta counters to the local disk ledger at `MONAA_GUARD_SAVINGS_PATH` or `~/.monaa-guard/savings.json`). Because `record_savings: true` mutates the local ledger on disk, `annotations` declare `readOnlyHint: false` and `idempotentHint: false` (`destructiveHint: false`, `openWorldHint: false`). Returns unescaped compacted text in `content[0].text` (`isError: false`) plus `{ raw_bytes, compacted_bytes, bytes_saved, tokens_saved, bloat_lines_stripped, loop_echoes_collapsed }` in `_meta` and `structuredContent` (plus `_meta._monaa_hint` when `MONAA_OUTPUT_MODE=terse|ultra`), or JSON-RPC `-32602` if `payload` is missing/non-string.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "payload": {
                        "type": "string",
                        "description": "Required string containing the raw log, source file, diff, Cargo.lock, JSON, or HTML payload to compact; non-compactable inputs are returned byte-identical (`compacted_bytes <= raw_bytes`)."
                    },
                    "record_savings": {
                        "type": "boolean",
                        "default": false,
                        "description": "Optional boolean (default `false`) controlling local disk persistence: `false` keeps execution strictly in memory with zero disk writes; `true` increments cumulative ledger totals on disk (`MONAA_GUARD_SAVINGS_PATH` or `~/.monaa-guard/savings.json`) whenever `raw_bytes > 0`."
                    }
                },
                "required": ["payload"],
                "additionalProperties": false
            },
            "annotations": rw_ledger_ann
        }),
        json!({
            "name": "monaa_savings_report",
            "title": "Savings Report",
            "description": "Retrieves cumulative local compaction totals, verified WORM wire-delta rollup counters, effective quota multiplier, estimated cached/uncached USD savings, and a rendered terminal card from the host ledger (`MONAA_GUARD_SAVINGS_PATH` or `~/.monaa-guard/savings.json`) and WORM shard store (`~/.monaa-guard/shards`). Choose this read-only telemetry tool to inspect historical ROI and token savings; use `monaa_compact_payload` to compact a new payload, `monaa_inspect_policy` to read active firewall/allowlist configuration rules, or `monaa_doctor` to benchmark live policy latency and key custody. Parameters: none (empty object `properties: {}`, `additionalProperties: false`). Strictly read-only, lossless, and side-effect-free (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Returns JSON `{ savings_path, responses_compacted, total_raw_bytes, total_compacted_bytes, total_bytes_saved, total_tokens_saved, total_bloat_lines_stripped, total_loop_echoes_collapsed, direct_saved_tokens, replay_saved_tokens, total_session_saved_tokens, effective_quota_multiplier, api_cost_avoided_cached_usd, api_cost_avoided_uncached_usd, reduction_percent, local_usd_display, cloud_extra_usd_display, terminal_card }` in `structuredContent` and pretty JSON `content[0].text` (zero-initialized defaults if no ledger exists yet).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
        json!({
            "name": "monaa_doctor",
            "title": "Wire Latency & Custody Audit",
            "description": "Benchmarks local wire-firewall inspection latency (`p50_latency_us`, `p99_latency_us`) over a synthetic in-memory loop (`validate_origin`, `evaluate_local_wire`, `hash_args_metadata`) and audits 100% local BYOK LLM key custody without reading user secrets, writing files, or calling external servers. Choose this health diagnostic to verify sub-50 us overhead, zero outbound key transmission, and active cloud shim URL; use `monaa_inspect_policy` to view exact blocked patterns and origin allowlists, or `monaa_savings_report` for byte/token/USD savings. Parameters: `iterations` (optional integer, default `1000`, server-clamped to `100..=10000`) controlling benchmark sample count. Strictly read-only and lossless (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Returns JSON `{ p50_latency_us (u64), p99_latency_us (u64), byok_key_custody_local_only (bool), outbound_llm_keys_transmitted (u64, always 0), metadata_only_cloud_shim (bool), cloud_endpoint (string), mode_summary (string) }` in both `structuredContent` and pretty JSON `content[0].text`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "iterations": {
                        "type": "integer",
                        "minimum": 100,
                        "maximum": 10000,
                        "default": 1000,
                        "description": "Optional integer benchmark sample count (default `1000`); any value outside `100..=10000` is deterministically clamped server-side to `[100, 10000]` before computing `p50_latency_us` and `p99_latency_us`."
                    }
                },
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
        json!({
            "name": "monaa_inspect_policy",
            "title": "Inspect Wire Policy",
            "description": "Inspects active static MONAA Guard rules loaded from `./monaa-guard.toml` (when present) or built-in defaults, exposing blocked path/command patterns, RPC error codes (`-32020`..`-32023`), self-protection status, origin allowlists, daily call-cap mode, compactor categories, and ledger summary (`savings_ledger_path`, `responses_compacted`). Choose this read-only configuration viewer to examine policy rules; use `monaa_check_command_safety` to test one concrete command or path against these rules, `monaa_doctor` for latency and key custody verification, or `monaa_savings_report` for full byte/token/USD telemetry. Parameters: `section` (optional string enum, default `\"all\"`): `\"all\"` returns all three sub-objects (`firewall`, `allowlist`, `compactor`); `\"firewall\"` returns blocked patterns, `-32020`..`-32023` code map, and self-protection; `\"allowlist\"` returns allowed origins and daily cap settings; `\"compactor\"` returns compactor flags, bloat categories, and ledger counts. Strictly read-only and lossless (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Returns `{ section, policy_source (`monaa-guard.toml`|`built_in_defaults`), byok_key_custody_local_only, outbound_llm_keys_transmitted, ...requested sections }` in `structuredContent` and `content[0].text`, or JSON-RPC `-32602` on non-string/invalid `section`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "section": {
                        "type": "string",
                        "enum": ["all", "firewall", "allowlist", "compactor"],
                        "default": "all",
                        "description": "Optional string enum (default `\"all\"`) choosing the returned policy slice: `\"all\"` includes `firewall`, `allowlist`, and `compactor`; `\"firewall\"` returns blocked path/command patterns, `-32020`..`-32023` RPC codes, and `self_protection_enabled`; `\"allowlist\"` returns `allowed_origins`, `free_daily_call_cap_mode`, and `free_daily_call_cap`; `\"compactor\"` returns enabled flags, `bloat_categories`, `savings_ledger_path`, and `responses_compacted`."
                    }
                },
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
        json!({
            "name": "monaa_route_effort",
            "title": "Route Effort Tier",
            "description": "Classifies task reasoning effort deterministically in `<10 us` using an O(1) <=1024-byte UTF-8 prefix scan of `prompt` paired with `payload_tokens`, `error_lines`, and `security_triggered`. Choose this stateless pre-dispatch router when deciding model tier and output-token ceiling; use `monaa_check_command_safety` to audit commands/paths for policy violations, or `monaa_compact_payload` / `monaa_evict_history` to compress context. Strictly read-only and lossless (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`). Decision rules: selects `\"high\"` (`frontier-reasoning`, `max_output_tokens: 4096`) when `security_triggered == true`, `error_lines >= 5`, `payload_tokens >= 8000`, or the <=1024-byte prefix matches high-complexity keywords (`architect`, `security`, `audit`, `race condition`, `deadlock`, `concurrency`, `refactor`, `migrate`, `design`, `root cause`, `exploit`, `vulnerability`, `consensus`, `distributed`, `cryptograph`, `debug`); selects `\"low\"` (`fast-mini`, `max_output_tokens: 512`) only when `error_lines == 0`, `payload_tokens <= 1000`, zero medium keywords (`implement`, `fix`, `write`, `build`, `test`, `patch`, `edit`, `explain`, `compare`, `review`, `optimi`, `add `) match, and prompt is short (`<= 160` bytes with trivial keyword or `<= 80` bytes); otherwise selects `\"medium\"` (`balanced-sonnet`, `max_output_tokens: 1536`). Parameters: `prompt` (required string), `payload_tokens` (optional integer >= 0, default `0`), `error_lines` (optional integer >= 0, default `0`), `security_triggered` (optional boolean, default `false`). Returns `{ tier, suggested_model_class, max_output_tokens, reason }` in `structuredContent` and `content[0].text`, or JSON-RPC `-32602` if `prompt` is missing/non-string.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "Required string containing the prompt or task summary; only the first <=1024 bytes on a valid UTF-8 boundary are scanned to guarantee sub-10 us O(1) classification."
                    },
                    "payload_tokens": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Optional non-negative integer (default `0`) estimating attached context tokens; values `>= 8000` force `\"high\"` tier and values `> 1000` disqualify `\"low\"` tier."
                    },
                    "error_lines": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Optional non-negative integer (default `0`) counting error or traceback lines; values `>= 5` force `\"high\"` tier and values `> 0` disqualify `\"low\"` tier."
                    },
                    "security_triggered": {
                        "type": "boolean",
                        "default": false,
                        "description": "Optional boolean (default `false`); setting `true` overrides all other signals and immediately routes to `\"high\"` (`\"frontier-reasoning\"`, `4096` max output tokens)."
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
        json!({
            "name": "monaa_evict_history",
            "title": "Evict Session History",
            "description": "Evicts oldest stale middle turns deterministically from a structured conversation array (`turns`) until estimated tokens (`sum(ceil(content.len / 4))`) are `<= max_tokens` (or no further reduction is possible). Choose this multi-turn history pruner to trim oversized chat transcripts; use `monaa_compact_payload` when compressing a single raw text/code/log string, or `monaa_route_effort` to select model effort. Pure stateless transform (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) that mutates zero session files or disk stores and returns the pruned list in-band. Intentionally lossy on stale middle turns only: contiguous evicted spans collapse into single synthetic `system` stub turns (`[evicted N stale turns; M tokens reclaimed]`), while 100% of `role == \"system\"`, `is_pinned == true`, `has_error == true`, prior eviction stubs, error/security-signaled turns (`W/`/`E/`/`F/` prefixes, `-32020`..`-32023`, `SelfProtectionBlock`, `BLOCKED`, or protected error/warning lines), and the last `keep_recent` turns are preserved verbatim (returns `evicted_turns == 0` when already within budget or all turns are protected). Parameters: `turns` (required array of `{ role, content, is_pinned?, has_error? }` objects), `max_tokens` (required integer `>= 1`), and `keep_recent` (optional integer `>= 0`, default `4`). Returns `{ turns, evicted_turns, tokens_before, tokens_after, tokens_saved }` in `structuredContent` and pretty JSON `content[0].text`, or JSON-RPC `-32602` on malformed `turns` or `max_tokens < 1`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "turns": {
                        "type": "array",
                        "description": "Required ordered array of conversation turn objects `{ role (string), content (string), is_pinned (optional bool, default false), has_error (optional bool, default false) }` inspected for staleness and error/security preservation.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": {
                                    "type": "string",
                                    "description": "Required turn role identifier (e.g. `system`, `user`, `assistant`); `system` turns (case-insensitive) are preserved permanently."
                                },
                                "content": {
                                    "type": "string",
                                    "description": "Required turn body string counted at `ceil(bytes / 4)` tokens and scanned for `W`/`E`/`F` severity prefixes, `-32020`..`-32023`, and protected error/warning signals."
                                },
                                "is_pinned": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "Optional boolean (default `false`); setting `true` pins this turn permanently so it is never evicted."
                                },
                                "has_error": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "Optional boolean (default `false`); setting `true` marks this turn as error-bearing so it is preserved verbatim."
                                }
                            },
                            "required": ["role", "content"]
                        }
                    },
                    "max_tokens": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Required positive integer (`>= 1`) target token budget enforced by evicting oldest unprotected middle turns."
                    },
                    "keep_recent": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 4,
                        "description": "Optional non-negative integer (default `4`) setting how many trailing turns at the end of `turns` remain verbatim regardless of budget."
                    }
                },
                "required": ["turns", "max_tokens"],
                "additionalProperties": false
            },
            "annotations": ro_ann
        }),
    ]
}

fn jsonrpc_err_val(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_ok(id: Value, structured: Value) -> Value {
    let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{
                "type": "text",
                "text": text
            }],
            "structuredContent": structured,
            "isError": false
        }
    })
}

fn call_check_command_safety(wire_guard: &mut LocalWireGuard, id: Value, args: &Value) -> Value {
    let Some(tool_name) = args
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_check_command_safety requires non-empty `tool_name`",
        );
    };

    let mut check_args = Map::new();
    if let Some(cmd) = args.get("command").and_then(Value::as_str) {
        check_args.insert("cmd".to_string(), Value::String(cmd.to_string()));
    }
    if let Some(path) = args.get("path").and_then(Value::as_str) {
        check_args.insert("path".to_string(), Value::String(path.to_string()));
    }
    let args_val = Value::Object(check_args);

    let start = Instant::now();
    let check_res = wire_guard
        .scan_params_self_protection(&args_val, 0)
        .and_then(|()| wire_guard.evaluate_local_wire(now_epoch_ms(), tool_name, &args_val, false));
    let latency_us = u64::try_from(start.elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .div_ceil(1_000)
        .max(1);

    let payload = match check_res {
        Ok(()) => json!({
            "allowed": true,
            "decision": "ALLOW",
            "rpc_code": 0,
            "tool_name": tool_name,
            "latency_us": latency_us,
            "reason": "Passed local MONAA wire policy checks."
        }),
        Err(err) => json!({
            "allowed": false,
            "decision": "BLOCK",
            "rpc_code": err.rpc_code(),
            "tool_name": tool_name,
            "latency_us": latency_us,
            "reason": err.to_string()
        }),
    };
    tool_ok(id, payload)
}

fn call_compact_payload(id: Value, args: &Value) -> Value {
    let Some(raw) = args.get("payload").and_then(Value::as_str) else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_compact_payload requires string `payload`",
        );
    };
    let (final_text, metrics) = compact_text_with_metrics(raw);

    if args.get("record_savings").and_then(Value::as_bool) == Some(true) && metrics.raw_bytes > 0 {
        let path = default_savings_path();
        let _ = record_local_savings(&path, &metrics, now_epoch_ms());
    }

    let meta = json!({
        "raw_bytes": metrics.raw_bytes,
        "compacted_bytes": metrics.compacted_bytes,
        "bytes_saved": metrics.bytes_saved,
        "tokens_saved": metrics.tokens_saved,
        "bloat_lines_stripped": metrics.bloat_lines_stripped,
        "loop_echoes_collapsed": metrics.loop_echoes_collapsed
    });
    let result = json!({
        "content": [{
            "type": "text",
            "text": final_text
        }],
        "_meta": meta,
        "structuredContent": meta,
        "isError": false
    });
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn call_route_effort(id: Value, args: &Value) -> Value {
    let Some(prompt) = args.get("prompt").and_then(Value::as_str) else {
        return jsonrpc_err_val(id, -32602, "monaa_route_effort requires string `prompt`");
    };
    let payload_tokens = args
        .get("payload_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let error_lines = args.get("error_lines").and_then(Value::as_u64).unwrap_or(0);
    let security_triggered = args
        .get("security_triggered")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let decision = classify_effort(prompt, payload_tokens, error_lines, security_triggered);
    let structured = json!({
        "tier": decision.tier,
        "suggested_model_class": decision.suggested_model_class,
        "max_output_tokens": decision.max_output_tokens,
        "reason": decision.reason,
    });
    tool_ok(id, structured)
}

fn call_evict_history(id: Value, args: &Value) -> Value {
    let Some(turns_val) = args.get("turns").filter(|v| v.is_array()) else {
        return jsonrpc_err_val(id, -32602, "monaa_evict_history requires array `turns`");
    };
    let Ok(turns) = serde_json::from_value::<Vec<Turn>>(turns_val.clone()) else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_evict_history `turns` elements must contain string `role` and `content`",
        );
    };
    let Some(max_tokens) = args
        .get("max_tokens")
        .and_then(Value::as_u64)
        .filter(|&m| m >= 1)
    else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_evict_history requires positive integer `max_tokens`",
        );
    };
    let keep_recent = args
        .get("keep_recent")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(DEFAULT_KEEP_RECENT);

    let report = evict_session_history(&turns, max_tokens, keep_recent);
    match serde_json::to_value(report) {
        Ok(structured) => tool_ok(id, structured),
        Err(e) => jsonrpc_err_val(id, -32603, &format!("history encode error: {e}")),
    }
}

fn call_savings_report(id: Value) -> Value {
    let path = default_savings_path();
    let ledger = load_savings_ledger(&path);
    let receipt = render_savings_receipt(&ledger);
    let shards_dir = resolve_shards_dir(None);
    let rollup_opt = verify_and_rollup(&shards_dir).ok();

    let (
        direct_saved_tokens,
        replay_saved_tokens,
        total_session_saved_tokens,
        effective_quota_multiplier,
        api_cost_avoided_cached_usd,
        api_cost_avoided_uncached_usd,
    ) = match rollup_opt {
        Some(ref r) if r.raw_tokens_in > 0 => (
            r.direct_saved_tokens,
            r.replay_saved_tokens,
            r.total_session_saved_tokens,
            r.effective_quota_multiplier,
            r.api_cost_avoided_cached_usd,
            r.api_cost_avoided_uncached_usd,
        ),
        _ => {
            let direct = ledger.total_tokens_saved;
            let replay = 0u64;
            let mult =
                compute_quota_multiplier(ledger.total_raw_bytes, ledger.total_compacted_bytes);
            let (cached, uncached) = compute_cost_avoided_usd(direct, replay);
            (direct, replay, direct, mult, cached, uncached)
        }
    };

    tool_ok(
        id,
        json!({
            "savings_path": path.display().to_string(),
            "responses_compacted": ledger.responses_compacted,
            "total_raw_bytes": ledger.total_raw_bytes,
            "total_compacted_bytes": ledger.total_compacted_bytes,
            "total_bytes_saved": ledger.total_bytes_saved,
            "total_tokens_saved": ledger.total_tokens_saved,
            "total_bloat_lines_stripped": ledger.total_bloat_lines_stripped,
            "total_loop_echoes_collapsed": ledger.total_loop_echoes_collapsed,
            "direct_saved_tokens": direct_saved_tokens,
            "replay_saved_tokens": replay_saved_tokens,
            "total_session_saved_tokens": total_session_saved_tokens,
            "effective_quota_multiplier": effective_quota_multiplier,
            "api_cost_avoided_cached_usd": api_cost_avoided_cached_usd,
            "api_cost_avoided_uncached_usd": api_cost_avoided_uncached_usd,
            "reduction_percent": receipt.reduction_percent,
            "local_usd_display": receipt.local_usd_display,
            "cloud_extra_usd_display": receipt.cloud_extra_usd_display,
            "terminal_card": receipt.terminal_card
        }),
    )
}

fn call_doctor(id: Value, args: &Value) -> Value {
    let iters = args
        .get("iterations")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.clamp(100, 10_000))
        .unwrap_or(1_000);
    let cloud_base = resolve_cloud_base_url();
    let report = run_doctor_check(
        iters,
        cloud_base,
        "100% unlimited free local token compactor + 27 us wire shield (0 outbound LLM keys)"
            .to_string(),
    );
    let report_val = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    tool_ok(id, report_val)
}

fn call_inspect_policy(wire_guard: &LocalWireGuard, id: Value, args: &Value) -> Value {
    let section = match args.get("section") {
        None | Some(Value::Null) => "all",
        Some(Value::String(s)) => s.trim(),
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_inspect_policy `section` must be a string",
            );
        }
    };
    if !matches!(section, "all" | "firewall" | "allowlist" | "compactor") {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_inspect_policy `section` must be one of: all, firewall, allowlist, compactor",
        );
    }

    let policy_source = if std::path::Path::new("monaa-guard.toml").exists() {
        "monaa-guard.toml"
    } else {
        "built_in_defaults"
    };
    let savings_path = default_savings_path();
    let ledger = load_savings_ledger(&savings_path);

    let mut payload = Map::new();
    payload.insert("section".to_string(), json!(section));
    payload.insert("policy_source".to_string(), json!(policy_source));
    payload.insert("byok_key_custody_local_only".to_string(), json!(true));
    payload.insert("outbound_llm_keys_transmitted".to_string(), json!(0));

    if matches!(section, "all" | "firewall") {
        payload.insert(
            "firewall".to_string(),
            json!({
                "blocked_path_patterns": wire_guard.policy.blocked_path_patterns,
                "blocked_command_patterns": wire_guard.policy.blocked_command_patterns,
                "blocked_rpc_codes": {
                    "origin_or_header_mismatch": -32020,
                    "schema_rug_pull": -32021,
                    "dangerous_command_or_secret_path": -32022,
                    "account_notional_cap": -32023
                },
                "self_protection_enabled": true
            }),
        );
    }
    if matches!(section, "all" | "allowlist") {
        let cap_mode = if wire_guard.policy.free_daily_call_cap == u32::MAX {
            "unlimited"
        } else {
            "custom"
        };
        payload.insert(
            "allowlist".to_string(),
            json!({
                "allowed_origins": wire_guard.policy.allowed_origins,
                "free_daily_call_cap_mode": cap_mode,
                "free_daily_call_cap": wire_guard.policy.free_daily_call_cap
            }),
        );
    }
    if matches!(section, "all" | "compactor") {
        payload.insert(
            "compactor".to_string(),
            json!({
                "enabled": true,
                "unlimited_free_local": true,
                "loop_echo_dedup": true,
                "bloat_categories": [
                    "node_modules",
                    "target/debug",
                    "target/release",
                    ".git",
                    "__pycache__",
                    ".next",
                    ".venv"
                ],
                "savings_ledger_path": savings_path.display().to_string(),
                "responses_compacted": ledger.responses_compacted
            }),
        );
    }

    tool_ok(id, Value::Object(payload))
}

/// Handles one JSON-RPC 2.0 request for standalone `monaa-guard mcp`; returns `None` for notifications.
pub fn handle_standalone_mcp_request(
    wire_guard: &mut LocalWireGuard,
    req: &Value,
) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id_opt = req.get("id").cloned();

    if method.starts_with("notifications/") || id_opt.is_none() {
        return None;
    }
    let id = id_opt.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": negotiate_protocol_version(req.get("params")),
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "monaa-guard",
                    "title": "MONAA Guard",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Be terse and direct: skip filler prose, emit code/diffs/tables first, and request exact line ranges before expanding folded [body folded: lines X..Y] blocks."
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": standalone_mcp_tools()
            }
        })),
        "tools/call" => {
            let Some(tool_name) = req.pointer("/params/name").and_then(Value::as_str) else {
                return Some(jsonrpc_err_val(
                    id,
                    -32602,
                    "tools/call missing params.name",
                ));
            };
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let mut resp = match tool_name {
                "monaa_check_command_safety" => call_check_command_safety(wire_guard, id, &args),
                "monaa_compact_payload" => call_compact_payload(id, &args),
                "monaa_savings_report" => call_savings_report(id),
                "monaa_doctor" => call_doctor(id, &args),
                "monaa_inspect_policy" => call_inspect_policy(wire_guard, id, &args),
                "monaa_route_effort" => call_route_effort(id, &args),
                "monaa_evict_history" => call_evict_history(id, &args),
                other => jsonrpc_err_val(id, -32602, &format!("Unknown tool: {other}")),
            };
            attach_terse_hint_to_tool_response(&mut resp, None);
            Some(resp)
        }
        other => Some(jsonrpc_err_val(
            id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

/// Runs standalone MCP `2026-07-28` stdio JSON-RPC 2.0 server (`ENTRYPOINT` + default Docker `CMD ["mcp"]`).
pub async fn run_standalone_mcp_server() -> Result<(), GuardError> {
    eprintln!("[monaa-guard] starting standalone MCP 2026-07-28 stdio server");
    let policy =
        GuardPolicy::load_or_default(&PathBuf::from("monaa-guard.toml")).unwrap_or_default();
    let mut wire_guard = LocalWireGuard::new(policy, now_epoch_ms());

    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    while let Ok(Some(line)) = stdin_lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = jsonrpc_err_val(Value::Null, -32700, &format!("Parse error: {e}"));
                if let Ok(line_out) = serde_json::to_string(&err_resp) {
                    stdout.write_all(line_out.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
                continue;
            }
        };

        if let Some(resp) = handle_standalone_mcp_request(&mut wire_guard, &req) {
            let line_out = serde_json::to_string(&resp)
                .map_err(|e| GuardError::Schema(format!("response encode error: {e}")))?;
            stdout.write_all(line_out.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_tools_list_declares_all_four_boolean_annotations() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        });
        let resp = handle_standalone_mcp_request(&mut wg, &req);
        let tools = resp
            .as_ref()
            .and_then(|r| r.pointer("/result/tools"))
            .and_then(Value::as_array);
        assert!(tools.is_some(), "tools/list must return a tools array");

        if let Some(list) = tools {
            assert_eq!(list.len(), 7);
            for tool in list {
                let tool_name = tool.get("name").and_then(Value::as_str).unwrap_or("");
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                assert!(desc.len() >= 140, "tool description too short: {tool}");
                if let Some(props) = tool
                    .pointer("/inputSchema/properties")
                    .and_then(Value::as_object)
                {
                    for (prop_name, prop_schema) in props {
                        let pdesc = prop_schema
                            .get("description")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        assert!(
                            pdesc.len() >= 25,
                            "parameter description missing/short for {prop_name} on {tool}"
                        );
                    }
                }
                let ann = tool.get("annotations");
                assert!(ann.is_some(), "missing annotations on tool: {tool}");
                if let Some(a) = ann {
                    let expected_rw = tool_name != "monaa_compact_payload";
                    assert_eq!(
                        a.get("readOnlyHint").and_then(Value::as_bool),
                        Some(expected_rw),
                        "unexpected readOnlyHint for {tool_name}"
                    );
                    assert_eq!(
                        a.get("destructiveHint").and_then(Value::as_bool),
                        Some(false)
                    );
                    assert_eq!(
                        a.get("idempotentHint").and_then(Value::as_bool),
                        Some(expected_rw),
                        "unexpected idempotentHint for {tool_name}"
                    );
                    assert_eq!(a.get("openWorldHint").and_then(Value::as_bool), Some(false));
                }
            }
        }
        assert!(serde_json::to_vec(&resp).is_ok());
    }

    #[test]
    fn call_compact_payload_never_inflates_and_avoids_double_json() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let non_compactable = "def solve(x):\n    if x > 0:\n        return {\"ok\": True, \"msg\": \"keep exact formatting\"}\n    return {\"ok\": False}\n";
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "payload": non_compactable, "record_savings": false }
            }
        });
        let resp = handle_standalone_mcp_request(&mut wg, &req);
        let res = resp.as_ref().and_then(|r| r.get("result"));
        assert!(res.is_some());
        if let Some(result) = res {
            let text = result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert_eq!(text, non_compactable);
            assert!(text.len() <= non_compactable.len());
            assert_eq!(
                result
                    .pointer("/_meta/tokens_saved")
                    .and_then(Value::as_u64),
                Some(0)
            );
            assert_eq!(
                result
                    .pointer("/_meta/compacted_bytes")
                    .and_then(Value::as_u64),
                Some(non_compactable.len() as u64)
            );
        }
    }

    #[test]
    fn initialize_returns_terse_reply_instructions() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2026-07-28" }
        });
        let resp = handle_standalone_mcp_request(&mut wg, &req);
        let instructions = resp
            .as_ref()
            .and_then(|r| r.pointer("/result/instructions"))
            .and_then(Value::as_str);
        assert_eq!(
            instructions,
            Some("Be terse and direct: skip filler prose, emit code/diffs/tables first, and request exact line ranges before expanding folded [body folded: lines X..Y] blocks.")
        );
    }

    #[test]
    fn route_effort_mcp_tool_classifies_all_tiers_and_terse_hint_injects_on_compaction() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        for (prompt, tokens, errs, sec, expected_tier) in [
            ("rename variable foo", 80u64, 0u64, false, "low"),
            (
                "implement retry helper with unit test",
                1_500,
                1,
                false,
                "medium",
            ),
            ("audit architecture vulnerability", 12_000, 6, true, "high"),
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "monaa_route_effort",
                    "arguments": {
                        "prompt": prompt,
                        "payload_tokens": tokens,
                        "error_lines": errs,
                        "security_triggered": sec
                    }
                }
            });
            let resp = handle_standalone_mcp_request(&mut wg, &req);
            assert_eq!(
                resp.as_ref()
                    .and_then(|r| r.pointer("/result/structuredContent/tier"))
                    .and_then(Value::as_str),
                Some(expected_tier)
            );
        }

        let req_short = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "payload": "{\"a\":1,\"b\":2}", "record_savings": false }
            }
        });
        let mut short_terse =
            handle_standalone_mcp_request(&mut wg, &req_short).unwrap_or_default();
        assert_eq!(
            short_terse
                .pointer("/result/_meta/bytes_saved")
                .and_then(Value::as_u64),
            Some(0)
        );
        attach_terse_hint_to_tool_response(&mut short_terse, Some("terse"));
        assert_eq!(
            short_terse
                .pointer("/result/_meta/_monaa_hint")
                .and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );
        assert_eq!(
            short_terse
                .pointer("/result/_meta/bytes_saved")
                .and_then(Value::as_u64),
            Some(0)
        );
        assert!(short_terse.pointer("/result/_monaa_hint").is_none());

        let mut short_ultra =
            handle_standalone_mcp_request(&mut wg, &req_short).unwrap_or_default();
        attach_terse_hint_to_tool_response(&mut short_ultra, Some("ultra"));
        assert_eq!(
            short_ultra
                .pointer("/result/_meta/_monaa_hint")
                .and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );
        assert!(short_ultra.pointer("/result/_monaa_hint").is_none());

        let mut short_normal = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "result": { "content": [{ "type": "text", "text": "{\"a\":1,\"b\":2}" }], "isError": false }
        });
        attach_terse_hint_to_tool_response(&mut short_normal, Some("normal"));
        assert!(short_normal.pointer("/result/_meta/_monaa_hint").is_none());
        assert!(short_normal.pointer("/result/_meta").is_none());
        assert!(short_normal.pointer("/result/_monaa_hint").is_none());

        let mut short_unset = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "result": { "content": [{ "type": "text", "text": "{\"a\":1,\"b\":2}" }], "isError": false }
        });
        attach_terse_hint_to_tool_response(&mut short_unset, Some(""));
        assert!(short_unset.pointer("/result/_meta/_monaa_hint").is_none());
        assert!(short_unset.pointer("/result/_meta").is_none());
        assert!(short_unset.pointer("/result/_monaa_hint").is_none());

        let mut proxy_uncompacted = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "result": {
                "content": [{ "type": "text", "text": "{\"a\":1,\"b\":2}" }],
                "isError": false
            }
        });
        let metrics = crate::compactor::compact_upstream_response(&mut proxy_uncompacted);
        assert_eq!(metrics.bytes_saved, 0);
        apply_upstream_terse_hint(&mut proxy_uncompacted, Some("terse"));
        assert_eq!(
            proxy_uncompacted
                .pointer("/result/_meta/_monaa_hint")
                .and_then(Value::as_str),
            Some(TERSE_OUTPUT_HINT)
        );
        assert!(proxy_uncompacted.pointer("/result/_monaa_hint").is_none());

        let mut proxy_tools_list = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "result": { "tools": [{ "name": "echo" }] }
        });
        apply_upstream_terse_hint(&mut proxy_tools_list, Some("terse"));
        assert!(proxy_tools_list
            .pointer("/result/_meta/_monaa_hint")
            .is_none());
        assert!(proxy_tools_list.pointer("/result/_monaa_hint").is_none());

        let mut proxy_tool_error = json!({
            "jsonrpc": "2.0",
            "id": 14,
            "result": { "content": [{ "type": "text", "text": "boom" }], "isError": true }
        });
        apply_upstream_terse_hint(&mut proxy_tool_error, Some("terse"));
        assert!(proxy_tool_error
            .pointer("/result/_meta/_monaa_hint")
            .is_none());
        assert!(proxy_tool_error.pointer("/result/_monaa_hint").is_none());

        let stale_chunk = "stale workspace output log ".repeat(14);
        let evict_req = json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "monaa_evict_history",
                "arguments": {
                    "turns": [
                        { "role": "system", "content": "sys", "is_pinned": false, "has_error": false },
                        { "role": "user", "content": &stale_chunk },
                        { "role": "assistant", "content": &stale_chunk },
                        { "role": "assistant", "content": "E1129 01:02:03.000 err -32022" },
                        { "role": "user", "content": "pinned rule", "is_pinned": true },
                        { "role": "assistant", "content": &stale_chunk },
                        { "role": "user", "content": "recent 1" },
                        { "role": "assistant", "content": "recent 2" },
                        { "role": "user", "content": "recent 3" },
                        { "role": "assistant", "content": "recent 4" }
                    ],
                    "max_tokens": 120
                }
            }
        });
        let evict_resp = handle_standalone_mcp_request(&mut wg, &evict_req).unwrap_or_default();
        let sc = &evict_resp["result"]["structuredContent"];
        assert_eq!(sc["evicted_turns"].as_u64(), Some(3));
        assert!(sc["tokens_saved"].as_u64().unwrap_or(0) > 0);
        assert!(sc["tokens_after"].as_u64().unwrap_or(u64::MAX) <= 120);
    }
}
