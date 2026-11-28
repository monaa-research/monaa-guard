use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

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
    default_savings_path, format_trial_reminder_notification, load_savings_ledger,
};
use crate::error::GuardError;
use crate::now_epoch_ms;
use crate::policy::{
    extract_sanitized_financial_metadata, is_financial_mcp_tool, LocalWireGuard,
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

/// Compacts verbose upstream responses locally (`0` cloud calls) and, for `tools/list`, forwards tool schema metadata to closed-source cloud when Pro/Trial cert is configured.
pub async fn inspect_upstream_response(
    state: &mut ClientShimState,
    body: &mut Value,
) -> Result<(), GuardError> {
    let compact_metrics = crate::compactor::compact_upstream_response(body);
    if compact_metrics.raw_bytes > 0 {
        let savings_path = crate::compactor::default_savings_path();
        let _ = crate::compactor::record_local_savings(
            &savings_path,
            &compact_metrics,
            crate::now_epoch_ms(),
        );
    }

    if body.pointer("/result/tools").is_none() && body.get("tools").is_none() {
        return Ok(());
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

    Ok(())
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
    eprintln!("[monaa-guard] starting thin MCP 2026-07-28 stdio client shim");

    let mut child = Command::new("sh")
        .arg("-c")
        .arg(upstream_cmd)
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
                    match inspect_upstream_response(&mut guard, &mut val).await {
                        Ok(()) => {
                            let notices: Vec<Value> =
                                std::mem::take(&mut guard.pending_notifications);
                            drop(guard);
                            if let Ok(serialized) = serde_json::to_string(&val) {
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
    Ok(())
}
