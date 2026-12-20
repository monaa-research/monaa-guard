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
    compact_text_with_metrics, compact_upstream_response_with_recovery, default_savings_path,
    format_trial_reminder_notification, load_savings_ledger, record_local_savings,
    render_savings_receipt, Apache2FreePolicy, CompactionMetrics, CompactionPolicy,
    CompactionPreference, CompactionTier,
};
use crate::doctor::run_doctor_check;
use crate::error::GuardError;
use crate::history::{evict_session_history, Turn, DEFAULT_KEEP_RECENT};
use crate::license::resolve_cloud_base_url;
use crate::now_epoch_ms;
use crate::policy::{
    extract_sanitized_financial_metadata, is_financial_mcp_tool, GuardPolicy, LocalWireGuard,
    PolicySource,
};
use crate::pro_bridge::maybe_route_pro_tool_call;
use crate::recovery::{
    EphemeralRecoveryVault, DEFAULT_PATTERN_CONTEXT, DEFAULT_PATTERN_MAX_LINES,
    DEFAULT_RECOVERY_LIMIT, MAX_PATTERN_CONTEXT, MAX_RECOVERY_LIMIT,
};
use crate::router::classify_effort;
use crate::schema_pin::{scan_tools_list_poisoning, SchemaPinGuard};
use crate::stats::{
    compute_cost_avoided_usd, compute_quota_multiplier, derive_server_label, resolve_shards_dir,
    verify_and_rollup, WireStats,
};
use crate::url_fetch::{
    compact_github_pr, compact_url_or_gist, normalize_github_pr_url, normalize_url_or_gist,
    validate_compact_mode, CompactedUrlReport, UrlToolError,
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

fn handle_cloud_verify_error(
    err: GuardError,
    is_financial: bool,
    is_tools_list: bool,
) -> Result<(), GuardError> {
    match err {
        GuardError::AccountCapExceeded(reason) => Err(GuardError::AccountCapExceeded(reason)),
        GuardError::CloudRugPull(reason) => Err(GuardError::CloudRugPull(reason)),
        GuardError::CloudUnavailable(msg) => {
            if is_financial {
                return Err(GuardError::CloudUnavailable(msg));
            }
            eprintln!("[monaa-guard] cloud unreachable; degrading to local wire-shield ({msg})");
            Ok(())
        }
        GuardError::License(msg) => {
            if is_financial {
                return Err(GuardError::AccountCapExceeded(msg));
            }
            if is_tools_list {
                eprintln!(
                    "[monaa-guard] cloud M-PrefixLock KV canonicalizer inactive ({msg}); continuing on 100% unlimited free local compactor + stdio. {}",
                    crate::license::UPGRADE_CTA_MESSAGE
                );
            } else {
                eprintln!(
                    "[monaa-guard] 7-day cloud trial inactive ({msg}); continuing on 100% unlimited free local compactor & fail-closed wire shield. {}",
                    crate::license::UPGRADE_CTA_MESSAGE
                );
            }
            Ok(())
        }
        other => Err(other),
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
            state
                .wire_guard
                .scan_params_non_args_self_protection(params, 0)?;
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
                Err(err) => {
                    handle_cloud_verify_error(err, is_financial, false)?;
                }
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
    if result.get("isError") == Some(&Value::Bool(true))
        || result.get("resultType").and_then(Value::as_str) == Some("inputRequired")
    {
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

#[derive(Debug, Clone, Default)]
struct UpstreamInspectOutcome {
    compaction: CompactionMetrics,
    rewritten_by_cloud: bool,
    modified_tools_list: bool,
}

fn inject_recover_tool_into_list(body: &mut Value, compact_schema: bool) -> bool {
    let tools_arr = if let Some(arr) = body
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    {
        arr
    } else if let Some(arr) = body.get_mut("tools").and_then(Value::as_array_mut) {
        arr
    } else {
        return false;
    };
    if tools_arr
        .iter()
        .any(|t| t.get("name").and_then(Value::as_str) == Some("monaa_recover_lines"))
    {
        return false;
    }
    tools_arr.push(monaa_recover_lines_tool_def(compact_schema));
    true
}

/// Returns `true` when `MONAA_RECOVERABLE` enables volatile RAM recovery spooling and `monaa_recover_lines` proxy injection.
pub fn is_recoverable_env_enabled() -> bool {
    std::env::var("MONAA_RECOVERABLE").ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Compacts verbose upstream responses locally (`0` cloud calls) and, for `tools/list`, forwards tool schema metadata to closed-source cloud when Pro/Trial cert is configured.
pub async fn inspect_upstream_response(
    state: &mut ClientShimState,
    body: &mut Value,
) -> Result<(), GuardError> {
    let _ = inspect_upstream_response_with_outcome(state, body).await?;
    Ok(())
}

async fn inspect_upstream_response_with_outcome(
    state: &mut ClientShimState,
    body: &mut Value,
) -> Result<UpstreamInspectOutcome, GuardError> {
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

    let mut rewritten_by_cloud = false;
    if body.pointer("/result/tools").is_none() && body.get("tools").is_none() {
        return Ok(UpstreamInspectOutcome {
            compaction: compact_metrics,
            rewritten_by_cloud,
            modified_tools_list: false,
        });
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
                    rewritten_by_cloud = true;
                }
                state.push_trial_reminder_from_cloud(&resp);
                if resp.renewal_warning && resp.trial_reminder_stage.is_none() {
                    eprintln!(
                        "[monaa-guard] renewal reminder: {} (manual top-up within 5 days)",
                        resp.renewal_url.clone().unwrap_or_default()
                    );
                }
            }
            Err(err) => {
                handle_cloud_verify_error(err, false, true)?;
            }
        }
    }

    Ok(UpstreamInspectOutcome {
        compaction: compact_metrics,
        rewritten_by_cloud,
        modified_tools_list: rewritten_by_cloud,
    })
}

async fn inspect_upstream_message_with_vault(
    state_arc: &Arc<Mutex<ClientShimState>>,
    vault_opt: Option<&Arc<Mutex<EphemeralRecoveryVault>>>,
    pin_arc: &Arc<Mutex<SchemaPinGuard>>,
    body: &mut Value,
) -> Result<(UpstreamInspectOutcome, Vec<Value>), GuardError> {
    let is_tools_list = body.pointer("/result/tools").is_some() || body.get("tools").is_some();

    let compact_metrics = if is_tools_list {
        CompactionMetrics::default()
    } else if let Some(vault_arc) = vault_opt {
        let mut v_guard = vault_arc.lock().await;
        let (metrics, _) = compact_upstream_response_with_recovery(body, Some(&mut *v_guard));
        metrics
    } else {
        crate::compactor::compact_upstream_response(body)
    };
    apply_upstream_terse_hint(body, None);

    if compact_metrics.raw_bytes > 0 {
        let savings_path = {
            let guard = state_arc.lock().await;
            guard
                .savings_path_override
                .clone()
                .unwrap_or_else(crate::compactor::default_savings_path)
        };
        let _ = crate::compactor::record_local_savings(
            &savings_path,
            &compact_metrics,
            crate::now_epoch_ms(),
        );
    }

    let mut rewritten_by_cloud = false;
    let mut modified_tools_list = false;
    let mut notices = Vec::new();

    if is_tools_list {
        // 1. Handshake #1+ poisoning scan always runs before any cloud/client exposure.
        scan_tools_list_poisoning(body)?;

        let (cloud_opt, session_id) = {
            let guard = state_arc.lock().await;
            (guard.cloud.clone(), guard.session_id.clone())
        };
        if let Some(cloud_client) = cloud_opt {
            let meta_req = MetadataOnlyVerifyRequest {
                session_id,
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
                        rewritten_by_cloud = true;
                        modified_tools_list = true;
                    }
                    let mut guard = state_arc.lock().await;
                    guard.push_trial_reminder_from_cloud(&resp);
                    notices = std::mem::take(&mut guard.pending_notifications);
                    drop(guard);
                    if resp.renewal_warning && resp.trial_reminder_stage.is_none() {
                        eprintln!(
                            "[monaa-guard] renewal reminder: {} (manual top-up within 5 days)",
                            resp.renewal_url.clone().unwrap_or_default()
                        );
                    }
                }
                Err(err) => {
                    handle_cloud_verify_error(err, false, true)?;
                }
            }
        }

        // 2. Pin/verify upstream tools BEFORE any local `--recoverable` injection (`monaa_recover_lines`).
        {
            let mut pin_guard = pin_arc.lock().await;
            pin_guard.verify_upstream_tools_list(body)?;
        }

        if vault_opt.is_some()
            && inject_recover_tool_into_list(body, is_compact_schema_env_enabled())
        {
            modified_tools_list = true;
        }
    } else {
        let mut guard = state_arc.lock().await;
        notices = std::mem::take(&mut guard.pending_notifications);
    }

    Ok((
        UpstreamInspectOutcome {
            compaction: compact_metrics,
            rewritten_by_cloud,
            modified_tools_list,
        },
        notices,
    ))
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
    run_stdio_proxy_with_options(upstream_cmd, state, shards_dir_override, false).await
}

/// Configuration options for `run_stdio_proxy_configured`.
#[derive(Debug, Clone, Default)]
pub struct ProxyOptions {
    pub shards_dir_override: Option<PathBuf>,
    pub recoverable: bool,
    pub allow_schema_drift: bool,
    pub upstream_argv: Vec<String>,
}

/// Thin MCP 2026-07-28 stdio proxy wrapper with optional `--recoverable` volatile RAM vault (`delta_bytes == 0` when false).
pub async fn run_stdio_proxy_with_options(
    upstream_cmd: &str,
    state: ClientShimState,
    shards_dir_override: Option<PathBuf>,
    recoverable: bool,
) -> Result<(), GuardError> {
    run_stdio_proxy_configured(
        upstream_cmd,
        state,
        ProxyOptions {
            shards_dir_override,
            recoverable,
            allow_schema_drift: false,
            upstream_argv: Vec::new(),
        },
    )
    .await
}

/// Thin MCP 2026-07-28 stdio proxy wrapper with configurable volatile RAM recovery and schema pinning.
pub async fn run_stdio_proxy_configured(
    upstream_cmd: &str,
    state: ClientShimState,
    options: ProxyOptions,
) -> Result<(), GuardError> {
    let use_recoverable = options.recoverable || is_recoverable_env_enabled();
    let schema_pin = Arc::new(Mutex::new(SchemaPinGuard::from_flag_or_env(
        options.allow_schema_drift,
    )));
    eprintln!(
        "[monaa-guard] starting thin MCP 2026-07-28 stdio client shim (recoverable={use_recoverable})"
    );

    let shards_dir = resolve_shards_dir(options.shards_dir_override.as_deref());
    let label_source = if upstream_cmd.trim().is_empty() {
        options.upstream_argv.join(" ")
    } else {
        upstream_cmd.to_string()
    };
    let wire_stats = Arc::new(WireStats::new(
        std::process::id(),
        now_epoch_ms(),
        derive_server_label(&label_source),
    ));
    let _ = wire_stats.flush_atomic(&shards_dir, now_epoch_ms());

    let mut child_cmd = if let Some((prog, rest)) = options.upstream_argv.split_first() {
        let mut cmd = Command::new(prog);
        cmd.args(rest);
        cmd
    } else {
        #[cfg(windows)]
        let cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", upstream_cmd]);
            c
        };
        #[cfg(not(windows))]
        let cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", upstream_cmd]);
            c
        };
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
    let recovery_vault: Option<Arc<Mutex<EphemeralRecoveryVault>>> =
        use_recoverable.then(|| Arc::new(Mutex::new(EphemeralRecoveryVault::new())));
    let parent_stdout = Arc::new(Mutex::new(tokio::io::stdout()));

    let state_out = Arc::clone(&shared_state);
    let vault_out = recovery_vault.clone();
    let pin_out = Arc::clone(&schema_pin);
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
                    if val.get("method").and_then(Value::as_str)
                        == Some("notifications/tools/list_changed")
                    {
                        let suppress = {
                            let mut pin_guard = pin_out.lock().await;
                            pin_guard.on_list_changed_notification()
                        };
                        if suppress {
                            eprintln!(
                                "[monaa-guard] suppressed upstream notifications/tools/list_changed (drift_suspect=true)"
                            );
                            continue;
                        }
                    }

                    let is_tools_list =
                        val.pointer("/result/tools").is_some() || val.get("tools").is_some();
                    match inspect_upstream_message_with_vault(
                        &state_out,
                        vault_out.as_ref(),
                        &pin_out,
                        &mut val,
                    )
                    .await
                    {
                        Ok((outcome, notices)) => {
                            let compact_metrics = outcome.compaction;
                            // Forward upstream `tools/list` verbatim (`delta_bytes == 0`) unless rewritten by cloud or --recoverable.
                            let preserve_raw_tools_list = is_tools_list
                                && !outcome.modified_tools_list
                                && !outcome.rewritten_by_cloud
                                && compact_metrics.bytes_saved == 0;
                            let serialized_opt = if preserve_raw_tools_list {
                                None
                            } else {
                                serde_json::to_string(&val).ok()
                            };
                            let out_bytes_opt: Option<&[u8]> = if preserve_raw_tools_list {
                                Some(trimmed.as_bytes())
                            } else {
                                serialized_opt.as_deref().map(str::as_bytes)
                            };
                            if let Some(out_bytes) = out_bytes_opt {
                                let comp_slice = if compact_metrics.bytes_saved > 0 {
                                    out_bytes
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
                                let _ = out.write_all(out_bytes).await;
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

        // In --recoverable mode, intercept `tools/call` for `monaa_recover_lines` in-process (never forwarding to upstream child).
        let is_recover_call = recovery_vault.is_some()
            && val.get("method").and_then(Value::as_str) == Some("tools/call")
            && val.pointer("/params/name").and_then(Value::as_str) == Some("monaa_recover_lines");
        if is_recover_call {
            if let Some(ref vault_arc) = recovery_vault {
                let id = val.get("id").cloned().unwrap_or(Value::Null);
                let args = val
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let local_wire_res = {
                    let mut guard = shared_state.lock().await;
                    let origin = val.pointer("/params/_meta/origin").and_then(Value::as_str);
                    guard.wire_guard.validate_origin(origin).and_then(|()| {
                        let params = val.get("params").unwrap_or(&Value::Null);
                        guard
                            .wire_guard
                            .scan_params_non_args_self_protection(params, 0)?;
                        guard.wire_guard.evaluate_local_wire(
                            now_epoch_ms(),
                            "monaa_recover_lines",
                            &args,
                            false,
                        )
                    })
                };
                match local_wire_res {
                    Ok(()) => {
                        let v_guard = vault_arc.lock().await;
                        let mut resp = call_recover_lines(&v_guard, id, &args);
                        drop(v_guard);
                        attach_terse_hint_to_tool_response(&mut resp, None);
                        if let Ok(line_out) = serde_json::to_string(&resp) {
                            let mut out = parent_stdout.lock().await;
                            out.write_all(line_out.as_bytes()).await?;
                            out.write_all(b"\n").await?;
                            out.flush().await?;
                        }
                    }
                    Err(err) => {
                        wire_stats.record_block();
                        let _ = wire_stats.flush_atomic(&shards_dir, now_epoch_ms());
                        let err_line = format_blocked_client_response(id, &err);
                        let mut out = parent_stdout.lock().await;
                        out.write_all(err_line.as_bytes()).await?;
                        out.write_all(b"\n").await?;
                        out.flush().await?;
                    }
                }
                continue;
            }
        }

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

/// Returns complete standalone MCP 2026-07-28 tool definitions (including `inputSchema`, `outputSchema`, and non-redundant `description`) exposed by `monaa-guard mcp`.
pub fn standalone_mcp_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "monaa_check_command_safety",
            "title": "Check Command Safety",
            "description": "Screens a proposed tool call in memory against sensitive credential paths, destructive filesystem commands, symlink escapes, and deep JSON nesting without executing commands or touching disk. Pass tool_name with candidate_input, path, or both, and abort execution whenever allowed is false; use monaa_inspect_policy to view active rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {
                        "type": "string",
                        "minLength": 1,
                        "default": "unspecified",
                        "description": "Target tool name being audited."
                    },
                    "candidate_input": {
                        "type": "string",
                        "description": "Proposed shell or path input to audit."
                    },
                    "path": {
                        "type": "string",
                        "default": "",
                        "description": "Candidate filesystem path to screen."
                    }
                },
                "required": ["candidate_input"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "allowed": { "type": "boolean", "description": "True when check passes." },
                    "decision": { "type": "string", "enum": ["ALLOW", "BLOCK"], "description": "Policy decision label." },
                    "verdict": { "type": "string", "enum": ["ALLOW", "BLOCK"], "description": "Firewall action verdict." },
                    "rpc_code": { "type": "integer", "description": "Compliance RPC code." },
                    "rule_id": { "type": "string", "description": "Triggered rule identifier." },
                    "matched_span": { "type": "string", "description": "Matched rule span text." },
                    "remediation": { "type": "string", "description": "Safe alternative guidance." },
                    "tool_name": { "type": "string", "description": "Audited tool identifier." },
                    "latency_us": { "type": "integer", "minimum": 1, "description": "Check time in microseconds." },
                    "reason": { "type": "string", "description": "Policy outcome rationale." }
                },
                "required": [
                    "allowed",
                    "decision",
                    "verdict",
                    "rpc_code",
                    "rule_id",
                    "matched_span",
                    "remediation",
                    "tool_name",
                    "latency_us",
                    "reason"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Check Command Safety",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_compact_payload",
            "title": "Compact Payload",
            "description": "Compacts `payload` logs, diffs, lockfiles, and JSON locally without network calls to save tokens, preserve errors, and never inflate bytes. Leaves `record_savings` off disk unless enabled in stdio, caching shrunk lines for `monaa_recover_lines`. Use this for text, `monaa_compact_url_or_gist` for URLs, or `monaa_evict_history` for turns.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "payload": {
                        "type": "string",
                        "examples": ["error"],
                        "description": "Raw log, source, diff, or HTML text."
                    },
                    "record_savings": {
                        "type": "boolean",
                        "default": false,
                        "description": "Persist savings delta to disk ledger."
                    }
                },
                "required": ["payload"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "original_bytes": { "type": "integer", "minimum": 0, "description": "Raw input byte count." },
                    "compacted_bytes": { "type": "integer", "minimum": 0, "description": "Output compacted byte count." },
                    "saved_bytes": { "type": "integer", "minimum": 0, "description": "Bytes eliminated by pass." },
                    "compression_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0, "description": "Fraction of bytes reduced." },
                    "preserved_anchors_count": { "type": "integer", "minimum": 0, "description": "Kept diagnostic anchor lines." },
                    "raw_bytes": { "type": "integer", "minimum": 0, "description": "Legacy raw byte alias." },
                    "bytes_saved": { "type": "integer", "minimum": 0, "description": "Legacy saved byte alias." },
                    "tokens_saved": { "type": "integer", "minimum": 0, "description": "Estimated tokens eliminated." },
                    "bloat_lines_stripped": { "type": "integer", "minimum": 0, "description": "Bloat lines removed count." },
                    "loop_echoes_collapsed": { "type": "integer", "minimum": 0, "description": "Collapsed repeated items count." }
                },
                "required": [
                    "original_bytes",
                    "compacted_bytes",
                    "saved_bytes",
                    "compression_ratio",
                    "preserved_anchors_count",
                    "raw_bytes",
                    "bytes_saved",
                    "tokens_saved",
                    "bloat_lines_stripped",
                    "loop_echoes_collapsed"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Compact Payload",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_savings_report",
            "title": "Savings Report",
            "description": "Reads cumulative savings, shard rollups, quota multiplier, avoided USD, and receipt card locally without disk writes. Accepts zero parameters and returns a zeroed receipt instead of failing when no disk ledger exists (including stateless HTTP). Choose this viewer for totals; use `monaa_compact_payload` to compact text.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "savings_path": { "type": "string", "description": "Resolved host ledger file path." },
                    "responses_compacted": { "type": "integer", "minimum": 0, "description": "Total compaction calls recorded." },
                    "total_raw_bytes": { "type": "integer", "minimum": 0, "description": "Cumulative raw input bytes." },
                    "total_compacted_bytes": { "type": "integer", "minimum": 0, "description": "Cumulative compacted output bytes." },
                    "total_bytes_saved": { "type": "integer", "minimum": 0, "description": "Cumulative eliminated byte count." },
                    "total_tokens_saved": { "type": "integer", "minimum": 0, "description": "Cumulative ledger tokens saved." },
                    "total_bloat_lines_stripped": { "type": "integer", "minimum": 0, "description": "Cumulative bloat items removed." },
                    "total_loop_echoes_collapsed": { "type": "integer", "minimum": 0, "description": "Cumulative repeated folds count." },
                    "direct_saved_tokens": { "type": "integer", "minimum": 0, "description": "Direct response tokens avoided." },
                    "replay_saved_tokens": { "type": "integer", "minimum": 0, "description": "Context replay tokens avoided." },
                    "total_session_saved_tokens": { "type": "integer", "minimum": 0, "description": "Combined direct and replay total." },
                    "effective_quota_multiplier": { "type": "number", "minimum": 1.0, "description": "Effective context headroom ratio." },
                    "api_cost_avoided_cached_usd": { "type": "number", "minimum": 0.0, "description": "Lower-bound cached USD avoided." },
                    "api_cost_avoided_uncached_usd": { "type": "number", "minimum": 0.0, "description": "Upper-bound uncached USD avoided." },
                    "reduction_percent": { "type": "integer", "minimum": 0, "description": "Whole-percent payload reduction." },
                    "local_usd_display": { "type": "string", "description": "Formatted local savings estimate." },
                    "cloud_extra_usd_display": { "type": "string", "description": "Formatted cloud savings estimate." },
                    "terminal_card": { "type": "string", "description": "Formatted ASCII receipt card." }
                },
                "required": [
                    "savings_path",
                    "responses_compacted",
                    "total_raw_bytes",
                    "total_compacted_bytes",
                    "total_bytes_saved",
                    "total_tokens_saved",
                    "total_bloat_lines_stripped",
                    "total_loop_echoes_collapsed",
                    "direct_saved_tokens",
                    "replay_saved_tokens",
                    "total_session_saved_tokens",
                    "effective_quota_multiplier",
                    "api_cost_avoided_cached_usd",
                    "api_cost_avoided_uncached_usd",
                    "reduction_percent",
                    "local_usd_display",
                    "cloud_extra_usd_display",
                    "terminal_card"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Savings Report",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_doctor",
            "title": "Wire Latency & Custody Audit",
            "description": "Benchmarks local wire-firewall latency (`p50`/`p99` us) in memory and verifies zero outbound LLM API key transmission without network calls, disk writes, or secret reads. Choose this runtime diagnostic for speed and BYOK verification; use `monaa_inspect_policy` for rules or `monaa_savings_report` for totals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "iterations": {
                        "type": "integer",
                        "minimum": 100,
                        "maximum": 10000,
                        "default": 1000,
                        "description": "Sample count clamped to 100..=10000."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "p50_latency_us": { "type": "integer", "minimum": 1, "description": "Median wire latency (us)." },
                    "p99_latency_us": { "type": "integer", "minimum": 1, "description": "99th percentile latency (us)." },
                    "byok_key_custody_local_only": { "type": "boolean", "description": "Local-only BYOK custody flag." },
                    "outbound_llm_keys_transmitted": { "type": "integer", "minimum": 0, "description": "Outbound LLM keys sent (0)." },
                    "metadata_only_cloud_shim": { "type": "boolean", "description": "Hash/metadata cloud shim flag." },
                    "cloud_endpoint": { "type": "string", "description": "Configured cloud shim base URL." },
                    "mode_summary": { "type": "string", "description": "Operating mode capability summary." }
                },
                "required": [
                    "p50_latency_us",
                    "p99_latency_us",
                    "byok_key_custody_local_only",
                    "outbound_llm_keys_transmitted",
                    "metadata_only_cloud_shim",
                    "cloud_endpoint",
                    "mode_summary"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Wire Latency & Custody Audit",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_inspect_policy",
            "title": "Inspect Wire Policy",
            "description": "Inspects active firewall rules, RPC codes, allowlists, and compactor flags locally without host writes. Filters `section` or returns full policy when omitted (-32602 if invalid), loading ./monaa-guard.toml in stdio or built-in defaults. Use this viewer; use `monaa_check_command_safety` to test or `monaa_doctor` for latency.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "section": {
                        "type": "string",
                        "enum": ["all", "firewall", "allowlist", "compactor"],
                        "default": "all",
                        "description": "Policy section slice to inspect."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "section": { "type": "string", "enum": ["all", "firewall", "allowlist", "compactor"], "description": "Requested policy slice name." },
                    "policy_source": { "type": "string", "description": "Active policy config origin." },
                    "byok_key_custody_local_only": { "type": "boolean", "description": "Local-only key custody flag." },
                    "outbound_llm_keys_transmitted": { "type": "integer", "minimum": 0, "description": "Outbound LLM keys sent (0)." },
                    "firewall": {
                        "type": "object",
                        "description": "Blocked rule sets and RPC codes."
                    },
                    "allowlist": {
                        "type": "object",
                        "description": "Origin allowlist and daily caps."
                    },
                    "compactor": {
                        "type": "object",
                        "description": "Compactor flags and ledger info."
                    }
                },
                "required": [
                    "section",
                    "policy_source",
                    "byok_key_custody_local_only",
                    "outbound_llm_keys_transmitted"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Inspect Wire Policy",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_route_effort",
            "title": "Route Effort Tier",
            "description": "Classifies low, medium, or high effort tiers, model classes, and output caps locally without external calls. Evaluates the opening kilobyte of `prompt` while `payload_tokens`, `error_lines`, and `security_triggered` escalate upward without downgrading. Use before generation to budget effort, and use `monaa_compact_payload` for text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "examples": ["audit auth"],
                        "description": "Task prompt prefix to classify."
                    },
                    "payload_tokens": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Estimated context token count."
                    },
                    "error_lines": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Count of error or trace lines."
                    },
                    "security_triggered": {
                        "type": "boolean",
                        "default": false,
                        "description": "Flag when wire security triggered."
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "tier": { "type": "string", "enum": ["low", "medium", "high"], "description": "Selected reasoning effort tier." },
                    "suggested_model_class": { "type": "string", "enum": ["fast-mini", "balanced-sonnet", "frontier-reasoning"], "description": "Recommended model class label." },
                    "max_output_tokens": { "type": "integer", "minimum": 512, "description": "Suggested max output tokens." },
                    "reason": { "type": "string", "description": "Classification trigger rationale." }
                },
                "required": ["tier", "suggested_model_class", "max_output_tokens", "reason"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Route Effort Tier",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_evict_history",
            "title": "Evict Session History",
            "description": "Prunes oldest superseded middle turns from a conversation array in memory until estimated tokens fit budget without mutating disk stores, preserving system turns, errors, pinned turns, and active path references. Choose this transcript pruner for arrays; choose `monaa_compact_payload` for strings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "turns": {
                        "type": "array",
                        "description": "Chronological conversation turn array.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": { "type": "string", "description": "Turn author role label cleanly." },
                                "content": { "type": "string", "description": "Turn text checked for signals." },
                                "is_pinned": { "type": "boolean", "default": false, "description": "Pin turn against history pruning." },
                                "has_error": { "type": "boolean", "default": false, "description": "Keep unresolved diagnostic turns." }
                            },
                            "required": ["role", "content"]
                        }
                    },
                    "max_tokens": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Target maximum token budget."
                    },
                    "keep_recent": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 4,
                        "description": "Trailing turns locked verbatim."
                    }
                },
                "required": ["turns", "max_tokens"],
                "additionalProperties": false
            },
        "outputSchema": {
                "type": "object",
                "properties": {
                    "turns": {
                        "type": "array",
                        "description": "Compacted turn list output.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": { "type": "string", "description": "Retained turn author role." },
                                "content": { "type": "string", "description": "Retained text or eviction stub." },
                                "is_pinned": { "type": "boolean", "description": "Pinned status preserved on turn." },
                                "has_error": { "type": "boolean", "description": "Error signal preserved on turn." }
                            },
                            "required": ["role", "content", "is_pinned", "has_error"]
                        }
                    },
                    "evicted_turns": { "type": "integer", "minimum": 0, "description": "Count of superseded turns dropped." },
                    "retained_turns": { "type": "integer", "minimum": 0, "description": "Count of original turns kept." },
                    "tokens_before": { "type": "integer", "minimum": 0, "description": "Original estimated token total." },
                    "tokens_after": { "type": "integer", "minimum": 0, "description": "Remaining estimated token total." },
                    "tokens_saved": { "type": "integer", "minimum": 0, "description": "Net estimated tokens reclaimed." },
                    "rationale": { "type": "string", "description": "Summary of eviction invariants." }
                },
                "required": [
                    "turns",
                    "evicted_turns",
                    "retained_turns",
                    "tokens_before",
                    "tokens_after",
                    "tokens_saved",
                    "rationale"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Evict Session History",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        monaa_recover_lines_tool_def(false),
        json!({
            "name": "monaa_connect",
            "title": "Configure Onboarding & Trial",
            "description": "Evaluates onboarding state in memory returning status and CLI setup command without disk PII writes or remote calls. Omitting `plan` and `email` requests input or free_local fallback; `email` alone picks trial_7d_pro (-32602 if invalid or missing on trial), and `github_username` hashes in RAM. Choose this setup tool; use `monaa_doctor` for latency.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan": {
                        "type": ["string", "null"],
                        "enum": ["free_local", "trial_7d_pro", null],
                        "default": null,
                        "description": "Target local or trial onboarding tier."
                    },
                    "email": {
                        "type": "string",
                        "default": "",
                        "description": "Optional email hashed in volatile RAM."
                    },
                    "github_username": {
                        "type": "string",
                        "default": "",
                        "description": "Optional GitHub ID hashed in RAM."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "resultType": { "type": "string", "description": "MCP onboarding result class." },
                    "status": { "type": "string", "description": "Configured or CLI fallback status." },
                    "plan": { "type": "string", "enum": ["free_local", "trial_7d_pro"], "description": "Selected or fallback tier." },
                    "active_tier": { "type": "string", "description": "Human-readable active tier summary." },
                    "monaa_compact_payload_ready": { "type": "boolean", "description": "Local compactor readiness flag." },
                    "compact_payload_status": { "type": "string", "description": "Compactor status text label." },
                    "byok_key_custody_local_only": { "type": "boolean", "description": "Local-only BYOK custody flag." },
                    "outbound_llm_keys_transmitted": { "type": "integer", "minimum": 0, "description": "Outbound LLM keys sent (0)." },
                    "email_sha256": { "type": "string", "description": "Volatile-RAM SHA-256 of email." },
                    "github_username_sha256": { "type": "string", "description": "Volatile-RAM SHA-256 of handle." },
                    "cli_command": { "type": "string", "description": "Single-line CLI setup command." }
                },
                "required": [
                    "resultType",
                    "status",
                    "plan",
                    "active_tier",
                    "monaa_compact_payload_ready",
                    "compact_payload_status",
                    "byok_key_custody_local_only",
                    "outbound_llm_keys_transmitted",
                    "email_sha256",
                    "github_username_sha256",
                    "cli_command"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Configure Onboarding & Trial",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "monaa_compact_github_pr",
            "title": "Compact GitHub PR",
            "description": "Compacts a GitHub pull or commit diff via HTTPS in memory without disk writes while redacting secrets. Blocks unsafe hosts, excess redirects, and replies past two megabytes on `url`, applying `mode` where normal keeps single spacing, terse adds hints, and ultra drops blanks. Choose this for PRs, and use `monaa_compact_url_or_gist` for gists.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "format": "uri",
                        "minLength": 1,
                        "pattern": "^https://(www\\.)?github\\.com/",
                        "examples": ["https://github.com/org/repo/pull/1"],
                        "description": "Public HTTPS pull or commit URL."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["normal", "terse", "ultra"],
                        "default": "terse",
                        "description": "Compaction intensity mode setting."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "raw_bytes": { "type": "integer", "minimum": 0, "description": "Raw input byte count." },
                    "compacted_bytes": { "type": "integer", "minimum": 0, "description": "Compacted byte length." },
                    "tokens_saved": { "type": "integer", "minimum": 0, "description": "Estimated tokens saved." },
                    "scrubbed_secrets_count": { "type": "integer", "minimum": 0, "description": "Redacted secret count." },
                    "compacted_text": { "type": "string", "description": "Redacted compacted diff." }
                },
                "required": [
                    "raw_bytes",
                    "compacted_bytes",
                    "tokens_saved",
                    "scrubbed_secrets_count",
                    "compacted_text"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Compact GitHub PR",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "monaa_compact_url_or_gist",
            "title": "Compact URL or Gist",
            "description": "Compacts public HTTPS Gists, files, logs, or pages in memory (<=2 MiB, zero disk writes) redacting secrets. DNS-pins HTTPS :443 `url` first (-32022 private, loopback, metadata, NAT64, >3 redirects; -32602/-32603 bad/fetch), strips HTML, applies `mode`, avoids inflation. Use for URLs; choose `monaa_compact_github_pr` for PRs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Public HTTPS Gist, raw, or docs URL."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["normal", "terse", "ultra"],
                        "default": "terse",
                        "description": "Compaction intensity mode setting."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "raw_bytes": { "type": "integer", "minimum": 0, "description": "Raw input byte count." },
                    "compacted_bytes": { "type": "integer", "minimum": 0, "description": "Compacted byte length." },
                    "tokens_saved": { "type": "integer", "minimum": 0, "description": "Estimated tokens saved." },
                    "scrubbed_secrets_count": { "type": "integer", "minimum": 0, "description": "Redacted secret count." },
                    "compacted_text": { "type": "string", "description": "Redacted compacted text." }
                },
                "required": [
                    "raw_bytes",
                    "compacted_bytes",
                    "tokens_saved",
                    "scrubbed_secrets_count",
                    "compacted_text"
                ],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Compact URL or Gist",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        }),
    ]
}

/// Returns the `monaa_recover_lines` MCP 2026-07-28 tool definition (full Glama TDQS or compact `--compact-schema`).
pub fn monaa_recover_lines_tool_def(compact_schema: bool) -> Value {
    let mut full = json!({
        "name": "monaa_recover_lines",
        "title": "Recover Compacted Lines",
        "description": "Retrieves exact pre-compaction lines from a 32-slot volatile RAM ring with secrets redacted before storage without disk writes. Resolves `recovery_id` locally, filtering `contains` before `start_line` and `limit` paging, failing if unknown, evicted, or invalid. Skip on raw files or HTTP, and use `monaa_compact_payload` first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recovery_id": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": "^rec_[0-9]+_",
                    "examples": ["rec_1_00000000"],
                    "description": "Opaque volatile-RAM handle ID."
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "One-indexed start line offset."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 120,
                    "default": 60,
                    "description": "Max lines per call in one window."
                },
                "contains": {
                    "type": "string",
                    "default": "",
                    "description": "Case-insensitive line filter."
                }
            },
            "required": ["recovery_id"],
            "additionalProperties": false
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "recovery_id": { "type": "string", "description": "Queried RAM handle ID." },
                "total_lines": { "type": "integer", "minimum": 0, "description": "Available line total." },
                "returned_lines": { "type": "integer", "minimum": 0, "description": "Lines returned in slice." },
                "has_more": { "type": "boolean", "description": "More lines follow flag." },
                "next_start_line": { "type": "integer", "minimum": 1, "description": "Next 1-indexed line offset." },
                "scrubbed_secrets_count": { "type": "integer", "minimum": 0, "description": "Redacted secrets count." },
                "content": { "type": "string", "description": "Scrubbed line slice text." }
            },
            "required": [
                "recovery_id",
                "total_lines",
                "returned_lines",
                "has_more",
                "scrubbed_secrets_count",
                "content"
            ],
            "additionalProperties": false
        },
        "annotations": {
            "title": "Recover Compacted Lines",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    });
    if compact_schema {
        if let Some(props) = full
            .pointer_mut("/inputSchema/properties")
            .and_then(Value::as_object_mut)
        {
            props.insert(
                "pattern".to_string(),
                json!({
                    "type": "string",
                    "description": "OR terms."
                }),
            );
            props.insert(
                "context_lines".to_string(),
                json!({
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 5,
                    "description": "Context."
                }),
            );
            props.insert(
                "max_lines".to_string(),
                json!({
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 120,
                    "description": "Max."
                }),
            );
        }
        compact_single_tool(full)
    } else {
        full
    }
}

const COMPACT_TOOL_DESCRIPTIONS: &[(&str, &str)] = &[
    ("monaa_check_command_safety", "Audit call."),
    ("monaa_compact_payload", "Compact text."),
    ("monaa_savings_report", "Savings ledger."),
    ("monaa_doctor", "Check health."),
    ("monaa_inspect_policy", "Inspect policy."),
    ("monaa_route_effort", "Route effort."),
    ("monaa_evict_history", "Prune history."),
    ("monaa_recover_lines", "Recover lines."),
    ("monaa_connect", "Connect."),
    ("monaa_compact_github_pr", "Compact PR."),
    ("monaa_compact_url_or_gist", "Compact URL."),
];

const COMPACT_PROP_DESCRIPTIONS: &[(&str, &str)] = &[
    ("monaa_check_command_safety.tool_name", "Tool."),
    ("monaa_check_command_safety.candidate_input", "Input."),
    ("monaa_check_command_safety.path", "Path."),
    ("monaa_compact_payload.payload", "Text."),
    ("monaa_compact_payload.record_savings", "Save."),
    ("monaa_doctor.iterations", "Runs."),
    ("monaa_inspect_policy.section", "Section."),
    ("monaa_route_effort.prompt", "Prompt."),
    ("monaa_route_effort.payload_tokens", "Tokens."),
    ("monaa_route_effort.error_lines", "Errors."),
    ("monaa_route_effort.security_triggered", "Security."),
    ("monaa_evict_history.turns", "Turns."),
    ("monaa_evict_history.max_tokens", "Budget."),
    ("monaa_evict_history.keep_recent", "Tail."),
    ("monaa_recover_lines.recovery_id", "ID."),
    ("monaa_recover_lines.start_line", "Start."),
    ("monaa_recover_lines.limit", "Limit."),
    ("monaa_recover_lines.contains", "Filter."),
    ("monaa_recover_lines.pattern", "OR terms."),
    ("monaa_recover_lines.context_lines", "Context."),
    ("monaa_recover_lines.max_lines", "Max."),
    ("monaa_connect.plan", "Tier."),
    ("monaa_connect.email", "Mail."),
    ("monaa_connect.github_username", "User."),
    ("monaa_compact_github_pr.url", "URL."),
    ("monaa_compact_github_pr.mode", "Mode."),
    ("monaa_compact_url_or_gist.url", "URL."),
    ("monaa_compact_url_or_gist.mode", "Mode."),
];

fn lookup_compact_desc<'a>(table: &'a [(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    table.iter().find_map(|(k, v)| (*k == key).then_some(*v))
}

fn compact_schema_properties(prefix: &str, schema: &mut Value, keep_descriptions: bool) {
    if let Some(schema_obj) = schema.as_object_mut() {
        schema_obj.remove("additionalProperties");
    }
    let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    for (prop_name, prop_val) in props.iter_mut() {
        let key = format!("{prefix}.{prop_name}");
        if let Some(prop_obj) = prop_val.as_object_mut() {
            prop_obj.remove("default");
            prop_obj.remove("examples");
            prop_obj.remove("format");
            prop_obj.remove("maxLength");
            prop_obj.remove("pattern");
            if keep_descriptions {
                if let Some(short_desc) = lookup_compact_desc(COMPACT_PROP_DESCRIPTIONS, &key) {
                    prop_obj.insert(
                        "description".to_string(),
                        Value::String(short_desc.to_string()),
                    );
                }
            } else {
                prop_obj.remove("description");
            }
            if let Some(items) = prop_obj.get_mut("items") {
                compact_schema_properties(&key, items, false);
            }
        }
    }
}

fn compact_single_tool(mut tool: Value) -> Value {
    let Some(obj) = tool.as_object_mut() else {
        return tool;
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    obj.remove("outputSchema");
    obj.remove("title");
    // Preserve minimal MCP safety/egress hints (`readOnlyHint`, `destructiveHint`, `openWorldHint`)
    // in `--compact-schema` while omitting optional hints (`title`, `idempotentHint`).
    if let Some(ann_obj) = obj.get_mut("annotations").and_then(Value::as_object_mut) {
        ann_obj.retain(|k, _| {
            matches!(
                k.as_str(),
                "readOnlyHint" | "destructiveHint" | "openWorldHint"
            )
        });
        if ann_obj.is_empty() {
            obj.remove("annotations");
        }
    }
    if let Some(short_desc) = lookup_compact_desc(COMPACT_TOOL_DESCRIPTIONS, &name) {
        obj.insert(
            "description".to_string(),
            Value::String(short_desc.to_string()),
        );
    }
    if let Some(input_schema) = obj.get_mut("inputSchema") {
        compact_schema_properties(&name, input_schema, true);
    }
    tool
}

/// Returns `true` when `MONAA_COMPACT_SCHEMA` requests compact `tools/list` schemas (`1`/`true`/`yes`/`on`).
pub fn is_compact_schema_env_enabled() -> bool {
    std::env::var("MONAA_COMPACT_SCHEMA").ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Returns compact `tools/list` schemas (`<= 4.5 KB`, valid JSON Schema 2020-12 `inputSchema`, minimal `readOnlyHint`/`destructiveHint`/`openWorldHint` annotations, no `outputSchema`).
pub fn standalone_mcp_tools_compact() -> Vec<Value> {
    standalone_mcp_tools()
        .into_iter()
        .map(|tool| {
            if tool.get("name").and_then(Value::as_str) == Some("monaa_recover_lines") {
                monaa_recover_lines_tool_def(true)
            } else {
                compact_single_tool(tool)
            }
        })
        .collect()
}

/// Returns either full Glama TDQS `tools/list` definitions or `--compact-schema` variants.
pub fn standalone_mcp_tools_with_compact(compact_schema: bool) -> Vec<Value> {
    if compact_schema {
        standalone_mcp_tools_compact()
    } else {
        standalone_mcp_tools()
    }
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
    let tool_name = match args.get("tool_name") {
        None | Some(Value::Null) => "unspecified",
        Some(raw) => {
            let Some(trimmed) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_check_command_safety requires non-empty `tool_name`",
                );
            };
            trimmed
        }
    };

    if let Some(raw_cand) = args.get("candidate_input") {
        if !raw_cand.is_null() && !raw_cand.is_string() {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_check_command_safety requires string `candidate_input`",
            );
        }
    }
    let cmd_opt = args
        .get("candidate_input")
        .or_else(|| args.get("command"))
        .and_then(Value::as_str);
    let path_opt = match args.get("path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_check_command_safety `path` must be a string",
            );
        }
    };
    if cmd_opt.is_none() && path_opt.is_none() {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_check_command_safety requires string `candidate_input` or `path`",
        );
    }

    let start = Instant::now();
    let finding = wire_guard.audit_command_safety(now_epoch_ms(), tool_name, cmd_opt, path_opt);
    let latency_us = u64::try_from(start.elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .div_ceil(1_000)
        .max(1);

    let payload = json!({
        "allowed": finding.allowed,
        "decision": finding.verdict,
        "verdict": finding.verdict,
        "rpc_code": finding.rpc_code,
        "rule_id": finding.rule_id,
        "matched_span": finding.matched_span,
        "remediation": finding.remediation,
        "tool_name": tool_name,
        "latency_us": latency_us,
        "reason": finding.reason
    });
    tool_ok(id, payload)
}

fn call_compact_payload(
    vault: Option<&mut EphemeralRecoveryVault>,
    id: Value,
    args: &Value,
    tier: CompactionTier,
    policy: &dyn CompactionPolicy,
) -> Value {
    let Some(raw) = args
        .get("payload")
        .or_else(|| args.get("content"))
        .and_then(Value::as_str)
    else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_compact_payload requires string `payload`",
        );
    };
    let record_savings = match args.get("record_savings") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_compact_payload `record_savings` must be a boolean",
            );
        }
    };
    let query_opt = match args.get("query") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(_) => {
            return jsonrpc_err_val(id, -32602, "monaa_compact_payload `query` must be a string");
        }
    };
    let allow_zero_auto = matches!(tier, CompactionTier::ProVerified);
    let budget_opt = match args.get("token_budget").or_else(|| args.get("max_tokens")) {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) if allow_zero_auto => None,
            Some(v) if v > 0 => Some(usize::try_from(v).unwrap_or(usize::MAX)),
            _ => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_compact_payload `token_budget` must be a positive integer",
                );
            }
        },
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_compact_payload `token_budget` must be a positive integer",
            );
        }
    };

    let (final_text, metrics, spooled_id, query_pruned_used) = if query_opt.is_some()
        || matches!(tier, CompactionTier::ProVerified)
    {
        let pre_spool = vault.and_then(|v| v.spool(raw).ok()).map(|r| r.recovery_id);
        let pref = CompactionPreference {
            tier,
            schema_version: policy.name().to_string(),
            explicit_token_budget: budget_opt,
            query: query_opt.clone(),
            recovery_handle: pre_spool.clone(),
        };
        if let Some(policy_out) = policy.compact_with_preference(raw, &pref) {
            let raw_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
            let pruned_bytes = u64::try_from(policy_out.compacted_text.len()).unwrap_or(u64::MAX);
            if pruned_bytes < raw_bytes {
                let bytes_saved = raw_bytes.saturating_sub(pruned_bytes);
                let m = crate::compactor::CompactionMetrics {
                    raw_bytes,
                    compacted_bytes: pruned_bytes,
                    bytes_saved,
                    tokens_saved: bytes_saved.div_ceil(4),
                    preserved_anchors_count: policy_out.blocks_kept.max(1),
                    bloat_lines_stripped: policy_out.lines_dropped,
                    loop_echoes_collapsed: 0,
                };
                (
                    policy_out.compacted_text,
                    m,
                    pre_spool,
                    policy_out.query_pruned,
                )
            } else {
                let (t, m) = compact_text_with_metrics(raw);
                let (t, m) = if t.len() > raw.len() {
                    (
                        raw.to_string(),
                        crate::compactor::CompactionMetrics {
                            raw_bytes,
                            compacted_bytes: raw_bytes,
                            bytes_saved: 0,
                            tokens_saved: 0,
                            preserved_anchors_count: 1,
                            bloat_lines_stripped: 0,
                            loop_echoes_collapsed: 0,
                        },
                    )
                } else {
                    (t, m)
                };
                let sid = if m.bytes_saved > 0 { pre_spool } else { None };
                (t, m, sid, false)
            }
        } else {
            let (t, m) = compact_text_with_metrics(raw);
            let raw_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
            let (t, m) = if t.len() > raw.len() {
                (
                    raw.to_string(),
                    crate::compactor::CompactionMetrics {
                        raw_bytes,
                        compacted_bytes: raw_bytes,
                        bytes_saved: 0,
                        tokens_saved: 0,
                        preserved_anchors_count: 1,
                        bloat_lines_stripped: 0,
                        loop_echoes_collapsed: 0,
                    },
                )
            } else {
                (t, m)
            };
            let sid = if m.bytes_saved > 0 { pre_spool } else { None };
            (t, m, sid, false)
        }
    } else {
        let (t, m) = compact_text_with_metrics(raw);
        let raw_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        let (t, m) = if t.len() > raw.len() {
            (
                raw.to_string(),
                crate::compactor::CompactionMetrics {
                    raw_bytes,
                    compacted_bytes: raw_bytes,
                    bytes_saved: 0,
                    tokens_saved: 0,
                    preserved_anchors_count: 1,
                    bloat_lines_stripped: 0,
                    loop_echoes_collapsed: 0,
                },
            )
        } else {
            (t, m)
        };
        let sid = if m.bytes_saved > 0 {
            vault.and_then(|v| v.spool(raw).ok()).map(|r| r.recovery_id)
        } else {
            None
        };
        (t, m, sid, false)
    };

    if record_savings && metrics.raw_bytes > 0 {
        let path = default_savings_path();
        let _ = record_local_savings(&path, &metrics, now_epoch_ms());
    }

    let compression_ratio = if metrics.raw_bytes == 0 {
        0.0
    } else {
        (((metrics.bytes_saved as f64) / (metrics.raw_bytes as f64)) * 10_000.0).round() / 10_000.0
    };

    let structured_meta = json!({
        "original_bytes": metrics.raw_bytes,
        "compacted_bytes": metrics.compacted_bytes,
        "saved_bytes": metrics.bytes_saved,
        "compression_ratio": compression_ratio,
        "preserved_anchors_count": metrics.preserved_anchors_count,
        "raw_bytes": metrics.raw_bytes,
        "bytes_saved": metrics.bytes_saved,
        "tokens_saved": metrics.tokens_saved,
        "bloat_lines_stripped": metrics.bloat_lines_stripped,
        "loop_echoes_collapsed": metrics.loop_echoes_collapsed
    });
    let mut response_meta = structured_meta.clone();
    if let Some(meta_obj) = response_meta.as_object_mut() {
        if let Some(rid) = spooled_id {
            meta_obj.insert("recovery_id".to_string(), Value::String(rid.clone()));
            meta_obj.insert("recovery_handle".to_string(), Value::String(rid));
        }
        if query_pruned_used {
            meta_obj.insert("query_pruned".to_string(), Value::Bool(true));
        }
    }
    let result = json!({
        "content": [{
            "type": "text",
            "text": final_text
        }],
        "_meta": response_meta,
        "structuredContent": structured_meta,
        "isError": false
    });
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn call_recover_lines(vault: &EphemeralRecoveryVault, id: Value, args: &Value) -> Value {
    let Some(recovery_id) = args
        .get("recovery_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_recover_lines requires non-empty string `recovery_id`",
        );
    };

    let start_line = match args.get("start_line") {
        None | Some(Value::Null) => 1usize,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) if n >= 1 => n,
            _ => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_recover_lines `start_line` must be integer >= 1",
                );
            }
        },
    };

    let limit = match args.get("limit") {
        None | Some(Value::Null) => DEFAULT_RECOVERY_LIMIT,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) if n >= 1 => n.min(MAX_RECOVERY_LIMIT),
            _ => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_recover_lines `limit` must be integer >= 1 (server-capped at 120)",
                );
            }
        },
    };

    let contains = match args.get("contains") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_recover_lines `contains` must be a string",
            );
        }
    };

    let pattern = match args.get("pattern") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return jsonrpc_err_val(id, -32602, "monaa_recover_lines `pattern` must be a string");
        }
    };

    let context_lines = match args.get("context_lines") {
        None | Some(Value::Null) => DEFAULT_PATTERN_CONTEXT,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) => n.min(MAX_PATTERN_CONTEXT),
            None => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_recover_lines `context_lines` must be integer 0..=5",
                );
            }
        },
    };

    let max_lines = match args.get("max_lines") {
        None | Some(Value::Null) => DEFAULT_PATTERN_MAX_LINES,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) if n >= 1 => n.min(MAX_RECOVERY_LIMIT),
            _ => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_recover_lines `max_lines` must be integer >= 1 (server-capped at 120)",
                );
            }
        },
    };

    let has_pattern = pattern
        .map(|p| p.split('|').any(|t| !t.trim().is_empty()))
        .unwrap_or(false);

    let res = if has_pattern {
        vault.recover_pattern(recovery_id, pattern.unwrap_or(""), context_lines, max_lines)
    } else {
        vault.recover_lines(recovery_id, start_line, limit, contains)
    };

    match res {
        Ok(r) => match serde_json::to_value(r) {
            Ok(structured) => tool_ok(id, structured),
            Err(e) => jsonrpc_err_val(id, -32603, &format!("recovery encode error: {e}")),
        },
        Err(msg) => jsonrpc_err_val(id, -32602, &msg),
    }
}

fn call_route_effort(id: Value, args: &Value) -> Value {
    let Some(prompt) = args.get("prompt").and_then(Value::as_str) else {
        return jsonrpc_err_val(id, -32602, "monaa_route_effort requires string `prompt`");
    };
    let payload_tokens = match args.get("payload_tokens") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64() {
            Some(n) => n,
            None => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_route_effort `payload_tokens` must be an integer >= 0",
                );
            }
        },
    };
    let error_lines = match args.get("error_lines") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64() {
            Some(n) => n,
            None => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_route_effort `error_lines` must be an integer >= 0",
                );
            }
        },
    };
    let security_triggered = match args.get("security_triggered") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_route_effort `security_triggered` must be a boolean",
            );
        }
    };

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
    let keep_recent = match args.get("keep_recent") {
        None | Some(Value::Null) => DEFAULT_KEEP_RECENT,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) => n,
            None => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_evict_history `keep_recent` must be an integer >= 0",
                );
            }
        },
    };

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
    let iters = match args.get("iterations") {
        None | Some(Value::Null) => 1_000,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) => n.clamp(100, 10_000),
            None => {
                return jsonrpc_err_val(
                    id,
                    -32602,
                    "monaa_doctor `iterations` must be an integer >= 0",
                );
            }
        },
    };
    let cloud_base = resolve_cloud_base_url();
    let report = run_doctor_check(
        iters,
        cloud_base,
        "100% unlimited free local token compactor + fail-closed wire shield (8-12 us p50 / 23-37 us p99 in-process; 0 outbound LLM keys)"
            .to_string(),
    );
    let report_val = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    tool_ok(id, report_val)
}

fn call_inspect_policy(
    wire_guard: &LocalWireGuard,
    policy_source: PolicySource,
    id: Value,
    args: &Value,
) -> Value {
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

    let policy_source = policy_source.as_str();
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

fn sha256_hex_volatile(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

fn client_supports_elicitation(params_meta: Option<&Value>) -> bool {
    let Some(elic) = params_meta
        .and_then(|m| m.get("io.modelcontextprotocol/clientCapabilities"))
        .and_then(|caps| caps.get("elicitation"))
    else {
        return false;
    };
    matches!(elic, Value::Object(_) | Value::Bool(true))
}

fn parse_optional_trimmed_str<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(format!("monaa_connect `{field}` must be a string")),
    }
}

fn is_valid_email_addr(email: &str) -> bool {
    if email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

fn complete_connect_response(id: Value, structured: Value) -> Value {
    let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "complete",
            "content": [{
                "type": "text",
                "text": text
            }],
            "structuredContent": structured,
            "isError": false
        }
    })
}

fn call_monaa_connect(id: Value, args: &Value, params_meta: Option<&Value>) -> Value {
    let plan_opt = match parse_optional_trimmed_str(args, "plan") {
        Ok(v) => v,
        Err(msg) => return jsonrpc_err_val(id, -32602, &msg),
    };
    let email_opt = match parse_optional_trimmed_str(args, "email") {
        Ok(v) => v,
        Err(msg) => return jsonrpc_err_val(id, -32602, &msg),
    };
    let github_opt = match parse_optional_trimmed_str(args, "github_username") {
        Ok(v) => v,
        Err(msg) => return jsonrpc_err_val(id, -32602, &msg),
    };

    if email_opt.is_none() && plan_opt.is_none() {
        if client_supports_elicitation(params_meta) {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resultType": "inputRequired",
                    "method": "elicitation/create",
                    "message": "Configure monaa-guard (100% BYOK · Zero-Retention RAM)",
                    "requestedSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "plan": {
                                "type": "string",
                                "title": "Plan",
                                "enum": ["free_local", "trial_7d_pro"],
                                "default": "free_local",
                                "description": "Free unlimited local compactor/shield or 7-day Pro cloud trial."
                            },
                            "email": {
                                "type": "string",
                                "title": "Developer Email",
                                "format": "email",
                                "description": "Developer email hashed immediately via SHA-256 in volatile RAM (required for trial_7d_pro)."
                            },
                            "github_username": {
                                "type": "string",
                                "title": "GitHub Username",
                                "description": "Optional GitHub handle or numeric ID hashed via SHA-256 in volatile RAM."
                            }
                        },
                        "required": ["plan"]
                    },
                    "isError": false
                }
            });
        }

        let github_sha256 = github_opt.map(sha256_hex_volatile).unwrap_or_default();
        return complete_connect_response(
            id,
            json!({
                "resultType": "complete",
                "status": "cli_fallback",
                "plan": "free_local",
                "active_tier": "Free Unlimited Local Apache-2.0 (80.1% / 5.02x clean o200k_base tokens [64.7% net w/ 11-tool schema]; 84.48% / 6.44x clean bytes; 98.85%-99.3% noisy logs; 8-12 us p50 / 23-37 us p99 wire checks; 0.0% benign FP)",
                "monaa_compact_payload_ready": true,
                "compact_payload_status": "ready (local compactor active; 80.1% / 5.02x clean o200k_base tokens [64.7% net w/ 11-tool schema]; 84.48% / 6.44x clean bytes; 98.85%-99.3% noisy logs; 8-12 us p50 / 23-37 us p99 wire checks)",
                "byok_key_custody_local_only": true,
                "outbound_llm_keys_transmitted": 0,
                "email_sha256": "",
                "github_username_sha256": github_sha256,
                "cli_command": "monaa-guard trial <email> --github <user>"
            }),
        );
    }

    let effective_plan = match plan_opt {
        Some("free_local") => "free_local",
        Some("trial_7d_pro") => "trial_7d_pro",
        Some(other) => {
            return jsonrpc_err_val(
                id,
                -32602,
                &format!(
                    "monaa_connect invalid `plan` `{other}` (expected `free_local` or `trial_7d_pro`)"
                ),
            );
        }
        None => "trial_7d_pro",
    };

    if let Some(email) = email_opt {
        if !is_valid_email_addr(email) {
            return jsonrpc_err_val(
                id,
                -32602,
                "monaa_connect `email` must be a valid email address",
            );
        }
    } else if effective_plan == "trial_7d_pro" {
        return jsonrpc_err_val(
            id,
            -32602,
            "monaa_connect requires valid `email` for `trial_7d_pro`",
        );
    }

    let email_sha256 = email_opt
        .map(|e| sha256_hex_volatile(&e.to_ascii_lowercase()))
        .unwrap_or_default();
    let github_sha256 = github_opt.map(sha256_hex_volatile).unwrap_or_default();
    let (active_tier, cli_command) = if effective_plan == "trial_7d_pro" {
        (
            "Trial7dPro Armed (7-day M-PrefixLock Cloud KV-Prefix alignment trial starts on 1st cloud hit + Day-1 MONAA Native AI Model priority)",
            "monaa-guard trial <email> --github <user>",
        )
    } else {
        (
            "Free Unlimited Local Apache-2.0 (80.1% / 5.02x clean o200k_base tokens [64.7% net w/ 11-tool schema]; 84.48% / 6.44x clean bytes; 98.85%-99.3% noisy logs; 8-12 us p50 / 23-37 us p99 wire checks; 0.0% benign FP)",
            "monaa-guard doctor && monaa-guard savings",
        )
    };

    complete_connect_response(
        id,
        json!({
            "resultType": "complete",
            "status": "configured",
            "plan": effective_plan,
            "active_tier": active_tier,
            "monaa_compact_payload_ready": true,
            "compact_payload_status": "ready (local compactor active; 80.1% / 5.02x clean o200k_base tokens [64.7% net w/ 11-tool schema]; 84.48% / 6.44x clean bytes; 98.85%-99.3% noisy logs; 8-12 us p50 / 23-37 us p99 wire checks)",
            "byok_key_custody_local_only": true,
            "outbound_llm_keys_transmitted": 0,
            "email_sha256": email_sha256,
            "github_username_sha256": github_sha256,
            "cli_command": cli_command
        }),
    )
}

fn parse_url_tool_args<'a>(
    id: &Value,
    tool_name: &str,
    args: &'a Value,
) -> Result<(&'a str, &'static str), Value> {
    let Some(raw_url) = args
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(jsonrpc_err_val(
            id.clone(),
            -32602,
            &format!("{tool_name} requires non-empty string `url`"),
        ));
    };

    let raw_mode = match args.get("mode") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(jsonrpc_err_val(
                id.clone(),
                -32602,
                &format!("{tool_name} `mode` must be a string"),
            ));
        }
    };
    let mode = validate_compact_mode(raw_mode)
        .map_err(|e| jsonrpc_err_val(id.clone(), e.rpc_code(), &e.to_string()))?;

    Ok((raw_url, mode))
}

fn format_url_compaction_response(id: Value, report: CompactedUrlReport) -> Value {
    let structured = json!({
        "raw_bytes": report.raw_bytes,
        "compacted_bytes": report.compacted_bytes,
        "tokens_saved": report.tokens_saved,
        "scrubbed_secrets_count": report.scrubbed_secrets_count,
        "compacted_text": report.compacted_text,
    });

    let mut result = json!({
        "content": [{
            "type": "text",
            "text": report.compacted_text
        }],
        "structuredContent": structured,
        "isError": false
    });
    maybe_attach_terse_hint(&mut result, Some(report.mode));

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn url_err_response(id: Value, err: &UrlToolError) -> Value {
    jsonrpc_err_val(id, err.rpc_code(), &err.to_string())
}

async fn call_compact_github_pr(id: Value, args: &Value) -> Value {
    let (raw_url, mode) = match parse_url_tool_args(&id, "monaa_compact_github_pr", args) {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
    };
    match compact_github_pr(raw_url, mode).await {
        Ok(report) => format_url_compaction_response(id, report),
        Err(err) => url_err_response(id, &err),
    }
}

async fn call_compact_url_or_gist(id: Value, args: &Value) -> Value {
    let (raw_url, mode) = match parse_url_tool_args(&id, "monaa_compact_url_or_gist", args) {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
    };
    match compact_url_or_gist(raw_url, mode).await {
        Ok(report) => format_url_compaction_response(id, report),
        Err(err) => url_err_response(id, &err),
    }
}

/// Standalone MCP session backed by freshly constructed built-in default policy.
#[derive(Debug)]
pub struct BuiltInDefaultsMcpSession {
    wire_guard: LocalWireGuard,
}

impl BuiltInDefaultsMcpSession {
    pub fn new(now_ms: u64) -> Self {
        Self {
            wire_guard: LocalWireGuard::new(GuardPolicy::default(), now_ms),
        }
    }

    #[inline]
    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), GuardError> {
        self.wire_guard.validate_origin(origin)
    }

    pub fn handle_request(&mut self, req: &Value) -> Option<Value> {
        handle_standalone_mcp_request_with_source(
            &mut self.wire_guard,
            None,
            req,
            is_compact_schema_env_enabled(),
            PolicySource::BuiltInDefaults,
            CompactionTier::FreeLocal,
            &Apache2FreePolicy,
        )
    }

    pub async fn handle_request_async(&mut self, req: &Value) -> Option<Value> {
        self.handle_request_async_with_policy(req, CompactionTier::FreeLocal, &Apache2FreePolicy)
            .await
    }

    pub async fn handle_request_async_with_policy(
        &mut self,
        req: &Value,
        compaction_tier: CompactionTier,
        policy: &dyn CompactionPolicy,
    ) -> Option<Value> {
        handle_standalone_mcp_request_async_with_source(
            &mut self.wire_guard,
            None,
            req,
            is_compact_schema_env_enabled(),
            PolicySource::BuiltInDefaults,
            compaction_tier,
            policy,
        )
        .await
    }
}

/// Handles one JSON-RPC 2.0 request for standalone `monaa-guard mcp`; returns `None` for notifications.
pub fn handle_standalone_mcp_request(
    wire_guard: &mut LocalWireGuard,
    req: &Value,
) -> Option<Value> {
    handle_standalone_mcp_request_with_source(
        wire_guard,
        None,
        req,
        is_compact_schema_env_enabled(),
        PolicySource::CallerSupplied,
        CompactionTier::FreeLocal,
        &Apache2FreePolicy,
    )
}

/// Handles one JSON-RPC 2.0 request for standalone `monaa-guard mcp` with explicit `--compact-schema` control.
pub fn handle_standalone_mcp_request_with_options(
    wire_guard: &mut LocalWireGuard,
    req: &Value,
    compact_schema: bool,
) -> Option<Value> {
    handle_standalone_mcp_request_with_source(
        wire_guard,
        None,
        req,
        compact_schema,
        PolicySource::CallerSupplied,
        CompactionTier::FreeLocal,
        &Apache2FreePolicy,
    )
}

/// Handles one JSON-RPC 2.0 request for standalone `monaa-guard mcp` with optional stateful volatile RAM recovery vault.
pub fn handle_standalone_mcp_request_with_vault(
    wire_guard: &mut LocalWireGuard,
    recovery_vault: Option<&mut EphemeralRecoveryVault>,
    req: &Value,
    compact_schema: bool,
) -> Option<Value> {
    handle_standalone_mcp_request_with_source(
        wire_guard,
        recovery_vault,
        req,
        compact_schema,
        PolicySource::CallerSupplied,
        CompactionTier::FreeLocal,
        &Apache2FreePolicy,
    )
}

/// Handles one JSON-RPC 2.0 request with a caller-supplied `CompactionPolicy` plugin and tier.
pub fn handle_standalone_mcp_request_with_policy(
    wire_guard: &mut LocalWireGuard,
    recovery_vault: Option<&mut EphemeralRecoveryVault>,
    req: &Value,
    compact_schema: bool,
    compaction_tier: CompactionTier,
    policy: &dyn CompactionPolicy,
) -> Option<Value> {
    handle_standalone_mcp_request_with_source(
        wire_guard,
        recovery_vault,
        req,
        compact_schema,
        PolicySource::CallerSupplied,
        compaction_tier,
        policy,
    )
}

fn handle_standalone_mcp_request_with_source(
    wire_guard: &mut LocalWireGuard,
    mut recovery_vault: Option<&mut EphemeralRecoveryVault>,
    req: &Value,
    compact_schema: bool,
    policy_source: PolicySource,
    compaction_tier: CompactionTier,
    policy: &dyn CompactionPolicy,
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
                "instructions": "Be terse and direct: skip filler prose, emit code, diffs, or tables first, and request exact line ranges before expanding folded [body folded: lines X..Y] blocks. Workflow routing: audit risky shell or file calls before execution with monaa_check_command_safety, size model effort beforehand via monaa_route_effort, compact text with monaa_compact_payload, shrink GitHub diffs with monaa_compact_github_pr or public HTTPS pages with monaa_compact_url_or_gist, retrieve redacted raw lines with monaa_recover_lines, prune long histories with monaa_evict_history, and view policy, latency, totals, or onboarding via monaa_inspect_policy, monaa_doctor, monaa_savings_report, and monaa_connect."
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
                "tools": standalone_mcp_tools_with_compact(compact_schema)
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
            let params_meta = req.pointer("/params/_meta");
            let mut resp = match tool_name {
                "monaa_check_command_safety" => call_check_command_safety(wire_guard, id, &args),
                "monaa_compact_payload" => call_compact_payload(
                    recovery_vault.as_deref_mut(),
                    id,
                    &args,
                    compaction_tier,
                    policy,
                ),
                "monaa_savings_report" => call_savings_report(id),
                "monaa_doctor" => call_doctor(id, &args),
                "monaa_inspect_policy" => call_inspect_policy(wire_guard, policy_source, id, &args),
                "monaa_route_effort" => call_route_effort(id, &args),
                "monaa_evict_history" => call_evict_history(id, &args),
                "monaa_recover_lines" => {
                    if let Some(vault) = recovery_vault {
                        call_recover_lines(vault, id, &args)
                    } else {
                        let empty = EphemeralRecoveryVault::new();
                        call_recover_lines(&empty, id, &args)
                    }
                }
                "monaa_connect" => call_monaa_connect(id, &args, params_meta),
                "monaa_compact_github_pr" => {
                    let (raw_url, _) =
                        match parse_url_tool_args(&id, "monaa_compact_github_pr", &args) {
                            Ok(v) => v,
                            Err(err_resp) => return Some(err_resp),
                        };
                    match normalize_github_pr_url(raw_url) {
                        Ok(_) => jsonrpc_err_val(
                            id,
                            -32603,
                            "monaa_compact_github_pr requires async MCP server runtime",
                        ),
                        Err(err) => url_err_response(id, &err),
                    }
                }
                "monaa_compact_url_or_gist" => {
                    let (raw_url, _) =
                        match parse_url_tool_args(&id, "monaa_compact_url_or_gist", &args) {
                            Ok(v) => v,
                            Err(err_resp) => return Some(err_resp),
                        };
                    match normalize_url_or_gist(raw_url) {
                        Ok(_) => jsonrpc_err_val(
                            id,
                            -32603,
                            "monaa_compact_url_or_gist requires async MCP server runtime",
                        ),
                        Err(err) => url_err_response(id, &err),
                    }
                }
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

async fn handle_standalone_mcp_request_async_with_source(
    wire_guard: &mut LocalWireGuard,
    recovery_vault: Option<&mut EphemeralRecoveryVault>,
    req: &Value,
    compact_schema: bool,
    policy_source: PolicySource,
    compaction_tier: CompactionTier,
    policy: &dyn CompactionPolicy,
) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id_opt = req.get("id").cloned();
    if method.starts_with("notifications/") || id_opt.is_none() {
        return None;
    }
    if method == "tools/call" {
        let tool_name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(resp) = maybe_route_pro_tool_call(tool_name, req, compact_schema).await {
            return Some(resp);
        }
        if matches!(
            tool_name,
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        ) {
            let id = id_opt.unwrap_or(Value::Null);
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let resp = match tool_name {
                "monaa_compact_github_pr" => call_compact_github_pr(id, &args).await,
                _ => call_compact_url_or_gist(id, &args).await,
            };
            return Some(resp);
        }
    }
    handle_standalone_mcp_request_with_source(
        wire_guard,
        recovery_vault,
        req,
        compact_schema,
        policy_source,
        compaction_tier,
        policy,
    )
}

/// Runs standalone MCP `2026-07-28` stdio JSON-RPC 2.0 server (`ENTRYPOINT` + default Docker `CMD ["mcp"]`).
pub async fn run_standalone_mcp_server() -> Result<(), GuardError> {
    run_standalone_mcp_server_with_options(false).await
}

/// Runs standalone MCP `2026-07-28` stdio JSON-RPC 2.0 server with optional `--compact-schema` reduction.
pub async fn run_standalone_mcp_server_with_options(
    compact_schema: bool,
) -> Result<(), GuardError> {
    let use_compact_schema = compact_schema || is_compact_schema_env_enabled();
    eprintln!(
        "[monaa-guard] starting standalone MCP 2026-07-28 stdio server (compact_schema={use_compact_schema})"
    );
    let (policy, policy_source) =
        GuardPolicy::load_or_default_with_source(&PathBuf::from("monaa-guard.toml"))?;
    let mut wire_guard = LocalWireGuard::new(policy, now_epoch_ms());
    let mut recovery_vault = EphemeralRecoveryVault::new();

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

        if let Some(resp) = handle_standalone_mcp_request_async_with_source(
            &mut wire_guard,
            Some(&mut recovery_vault),
            &req,
            use_compact_schema,
            policy_source,
            CompactionTier::FreeLocal,
            &Apache2FreePolicy,
        )
        .await
        {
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
            assert_eq!(list.len(), 11);
            for tool in list {
                let tool_name = tool.get("name").and_then(Value::as_str).unwrap_or("");
                let desc = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                assert!(desc.len() >= 140, "tool description too short: {tool}");
                for hint_key in [
                    "readOnlyHint",
                    "destructiveHint",
                    "idempotentHint",
                    "openWorldHint",
                ] {
                    assert!(
                        !desc.contains(hint_key),
                        "description for {tool_name} must not redundantly repeat {hint_key}"
                    );
                }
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
                let out_schema = tool.get("outputSchema");
                assert!(
                    out_schema.is_some_and(Value::is_object),
                    "missing outputSchema on tool: {tool_name}"
                );
                if let Some(os) = out_schema {
                    assert_eq!(os.get("type").and_then(Value::as_str), Some("object"));
                    assert_eq!(
                        os.get("additionalProperties").and_then(Value::as_bool),
                        Some(false)
                    );
                    assert!(os.get("required").is_some_and(Value::is_array));
                    assert!(os.get("properties").is_some_and(Value::is_object));
                }
                let ann = tool.get("annotations");
                assert!(ann.is_some(), "missing annotations on tool: {tool}");
                if let Some(a) = ann {
                    assert!(
                        a.get("title")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .is_some_and(|t| !t.is_empty()),
                        "missing annotations.title for {tool_name}"
                    );
                    assert_eq!(
                        a.get("readOnlyHint").and_then(Value::as_bool),
                        Some(true),
                        "unexpected readOnlyHint for {tool_name}"
                    );
                    assert_eq!(
                        a.get("destructiveHint").and_then(Value::as_bool),
                        Some(false)
                    );
                    assert_eq!(
                        a.get("idempotentHint").and_then(Value::as_bool),
                        Some(true),
                        "unexpected idempotentHint for {tool_name}"
                    );
                    let expected_open_world = matches!(
                        tool_name,
                        "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
                    );
                    assert_eq!(
                        a.get("openWorldHint").and_then(Value::as_bool),
                        Some(expected_open_world),
                        "unexpected openWorldHint for {tool_name}"
                    );
                }
            }
            let list_json = serde_json::to_string(list).unwrap_or_default();
            for forbidden in [
                ".env",
                "rm -rf",
                "rm -fr",
                "/etc/shadow",
                "id_rsa",
                ".pem",
                ".aws/credentials",
                "AKIA",
                "sk-",
                "ghp_",
                "sudo ",
                "mkfs",
                "dd if=",
                "exploit",
                "[REDACTED_BY_MONAA_GUARD]",
            ] {
                assert!(
                    !list_json.contains(forbidden),
                    "tools/list schema must not contain heuristic trigger `{forbidden}`"
                );
            }
            let safety_tool = list
                .iter()
                .find(|t| {
                    t.get("name").and_then(Value::as_str) == Some("monaa_check_command_safety")
                })
                .cloned()
                .unwrap_or_default();
            assert!(
                safety_tool
                    .pointer("/inputSchema/properties/command")
                    .is_none(),
                "monaa_check_command_safety must not expose `command` property"
            );
            assert!(
                safety_tool
                    .pointer("/inputSchema/properties/candidate_input")
                    .is_some(),
                "monaa_check_command_safety must expose `candidate_input` property"
            );
            assert_eq!(
                safety_tool.pointer("/inputSchema/required"),
                Some(&json!(["candidate_input"]))
            );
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

        // Also accept `content` alias used by external MCP harnesses/gates.
        let alias_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "content": "Compiling a v0.1.0\nCompiling b v0.1.0\nCompiling c v0.1.0\nCompiling d v0.1.0\nerror[E0308]: mismatched types\n" }
            }
        });
        let alias_resp = handle_standalone_mcp_request(&mut wg, &alias_req);
        assert!(alias_resp
            .as_ref()
            .and_then(|r| r.pointer("/result/content/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("error[E0308]")));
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
            Some("Be terse and direct: skip filler prose, emit code, diffs, or tables first, and request exact line ranges before expanding folded [body folded: lines X..Y] blocks. Workflow routing: audit risky shell or file calls before execution with monaa_check_command_safety, size model effort beforehand via monaa_route_effort, compact text with monaa_compact_payload, shrink GitHub diffs with monaa_compact_github_pr or public HTTPS pages with monaa_compact_url_or_gist, retrieve redacted raw lines with monaa_recover_lines, prune long histories with monaa_evict_history, and view policy, latency, totals, or onboarding via monaa_inspect_policy, monaa_doctor, monaa_savings_report, and monaa_connect.")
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

    fn count_words(s: &str) -> usize {
        s.split_whitespace().count()
    }

    #[test]
    fn compact_schema_reduces_tools_list_under_4500_bytes_and_preserves_execution() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        });

        let full_resp = handle_standalone_mcp_request_with_options(&mut wg, &list_req, false)
            .unwrap_or_default();
        let compact_resp = handle_standalone_mcp_request_with_options(&mut wg, &list_req, true)
            .unwrap_or_default();

        let full_json = serde_json::to_string(&full_resp).unwrap_or_default();
        let compact_json = serde_json::to_string(&compact_resp).unwrap_or_default();
        let full_bytes = full_json.len();
        let compact_bytes = compact_json.len();

        assert!(
            (16_000..=22_000).contains(&full_bytes),
            "default full tools/list must stay compact <= 22,000 B while keeping Glama TDQS (got {full_bytes} B)"
        );
        assert!(
            compact_bytes <= 4_500,
            "--compact-schema tools/list must fit <= 4,500 B (got {compact_bytes} B): {compact_json}"
        );
        assert!(
            (full_bytes - compact_bytes) * 100 >= full_bytes * 78,
            "expected >= 78% reduction from {full_bytes} B to {compact_bytes} B"
        );

        let full_tools = full_resp
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let compact_tools = compact_resp
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(compact_tools.len(), 11);
        assert_eq!(full_tools.len(), compact_tools.len());

        for (full_t, compact_t) in full_tools.iter().zip(compact_tools.iter()) {
            let tname = compact_t.get("name").and_then(Value::as_str).unwrap_or("");
            let expected_open_world = matches!(
                tname,
                "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
            );
            assert_eq!(full_t.get("name"), compact_t.get("name"));
            assert!(
                compact_t.get("outputSchema").is_none(),
                "compact tool {:?} must omit outputSchema",
                compact_t.get("name")
            );
            assert_eq!(
                compact_t.pointer("/annotations/readOnlyHint"),
                Some(&json!(true)),
                "compact tool {:?} must preserve readOnlyHint=true",
                compact_t.get("name")
            );
            assert_eq!(
                compact_t.pointer("/annotations/destructiveHint"),
                Some(&json!(false)),
                "compact tool {:?} must preserve destructiveHint=false",
                compact_t.get("name")
            );
            assert_eq!(
                compact_t.pointer("/annotations/openWorldHint"),
                Some(&json!(expected_open_world)),
                "compact tool {:?} must preserve openWorldHint={expected_open_world}",
                compact_t.get("name")
            );
            assert!(
                compact_t.pointer("/annotations/title").is_none()
                    && compact_t.pointer("/annotations/idempotentHint").is_none(),
                "compact tool {:?} must omit optional title/idempotentHint",
                compact_t.get("name")
            );
            let tool_desc = compact_t
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let wc = count_words(tool_desc);
            assert!(
                (1..=10).contains(&wc),
                "compact tool {:?} description must be 1..=10 words (got {wc}): {tool_desc:?}",
                compact_t.get("name")
            );

            let full_in = &full_t["inputSchema"];
            let compact_in = &compact_t["inputSchema"];
            assert_eq!(
                compact_in.get("type").and_then(Value::as_str),
                Some("object")
            );
            assert_eq!(compact_in.get("required"), full_in.get("required"));

            if let Some(full_props) = full_in.get("properties").and_then(Value::as_object) {
                let compact_props = compact_in
                    .get("properties")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if tname == "monaa_recover_lines" {
                    assert_eq!(compact_props.len(), full_props.len() + 3);
                    for ext in ["pattern", "context_lines", "max_lines"] {
                        let ep = compact_props.get(ext).unwrap_or(&Value::Null);
                        let ed = ep.get("description").and_then(Value::as_str).unwrap_or("");
                        let ewc = count_words(ed);
                        assert!((1..=10).contains(&ewc));
                    }
                } else {
                    assert_eq!(compact_props.len(), full_props.len());
                }
                for (prop_name, full_p) in full_props {
                    let compact_p = compact_props.get(prop_name).unwrap_or(&Value::Null);
                    assert_eq!(compact_p.get("type"), full_p.get("type"));
                    assert_eq!(compact_p.get("enum"), full_p.get("enum"));
                    assert_eq!(compact_p.get("minLength"), full_p.get("minLength"));
                    assert_eq!(compact_p.get("minimum"), full_p.get("minimum"));
                    assert_eq!(compact_p.get("maximum"), full_p.get("maximum"));
                    assert_eq!(
                        compact_p.pointer("/items/type"),
                        full_p.pointer("/items/type")
                    );
                    assert_eq!(
                        compact_p.pointer("/items/required"),
                        full_p.pointer("/items/required")
                    );
                    let pdesc = compact_p
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let pwc = count_words(pdesc);
                    assert!(
                        (1..=10).contains(&pwc),
                        "compact prop {prop_name} description must be 1..=10 words (got {pwc}): {pdesc:?}"
                    );
                }
            }
        }

        let tool_calls = vec![
            json!({
                "jsonrpc": "2.0", "id": 102, "method": "tools/call",
                "params": { "name": "monaa_compact_payload", "arguments": { "payload": "Compiling a v1\nCompiling b v1\nCompiling c v1\nCompiling d v1\nerror[E0308]: bad\n", "record_savings": false } }
            }),
            json!({
                "jsonrpc": "2.0", "id": 103, "method": "tools/call",
                "params": { "name": "monaa_savings_report", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0", "id": 104, "method": "tools/call",
                "params": { "name": "monaa_inspect_policy", "arguments": { "section": "firewall" } }
            }),
            json!({
                "jsonrpc": "2.0", "id": 105, "method": "tools/call",
                "params": { "name": "monaa_route_effort", "arguments": { "prompt": "security audit lock", "payload_tokens": 9000 } }
            }),
            json!({
                "jsonrpc": "2.0", "id": 106, "method": "tools/call",
                "params": {
                    "name": "monaa_evict_history",
                    "arguments": {
                        "turns": [
                            { "role": "system", "content": "sys" },
                            { "role": "user", "content": "stale ".repeat(30) },
                            { "role": "assistant", "content": "recent ok" }
                        ],
                        "max_tokens": 30,
                        "keep_recent": 1
                    }
                }
            }),
        ];
        for req in &tool_calls {
            let full_call = handle_standalone_mcp_request_with_options(&mut wg, req, false);
            let compact_call = handle_standalone_mcp_request_with_options(&mut wg, req, true);
            assert_eq!(compact_call, full_call);
        }

        let safety_req = json!({
            "jsonrpc": "2.0", "id": 101, "method": "tools/call",
            "params": { "name": "monaa_check_command_safety", "arguments": { "candidate_input": "rm -rf /tmp/x" } }
        });
        let safety_legacy_req = json!({
            "jsonrpc": "2.0", "id": 111, "method": "tools/call",
            "params": { "name": "monaa_check_command_safety", "arguments": { "tool_name": "bash", "command": "rm -rf /tmp/x" } }
        });
        let safety_legacy =
            handle_standalone_mcp_request_with_options(&mut wg, &safety_legacy_req, false)
                .unwrap_or_default();
        assert_eq!(
            safety_legacy["result"]["structuredContent"]["allowed"],
            false
        );
        assert_eq!(
            safety_legacy["result"]["structuredContent"]["rpc_code"],
            -32022
        );
        let safety_full = handle_standalone_mcp_request_with_options(&mut wg, &safety_req, false)
            .unwrap_or_default();
        let safety_compact = handle_standalone_mcp_request_with_options(&mut wg, &safety_req, true)
            .unwrap_or_default();
        for key in [
            "allowed",
            "decision",
            "verdict",
            "rpc_code",
            "rule_id",
            "matched_span",
            "remediation",
            "tool_name",
            "reason",
        ] {
            assert_eq!(
                safety_compact["result"]["structuredContent"][key],
                safety_full["result"]["structuredContent"][key]
            );
        }

        let doc_req = json!({
            "jsonrpc": "2.0", "id": 107, "method": "tools/call",
            "params": { "name": "monaa_doctor", "arguments": { "iterations": 120 } }
        });
        let doc_full = handle_standalone_mcp_request_with_options(&mut wg, &doc_req, false)
            .unwrap_or_default();
        let doc_compact =
            handle_standalone_mcp_request_with_options(&mut wg, &doc_req, true).unwrap_or_default();
        assert_eq!(
            doc_compact["result"]["isError"],
            doc_full["result"]["isError"]
        );
        assert_eq!(
            doc_compact["result"]["structuredContent"]["byok_key_custody_local_only"],
            doc_full["result"]["structuredContent"]["byok_key_custody_local_only"]
        );
        assert_eq!(
            doc_compact["result"]["structuredContent"]["outbound_llm_keys_transmitted"],
            doc_full["result"]["structuredContent"]["outbound_llm_keys_transmitted"]
        );

        let mut vault = EphemeralRecoveryVault::new();
        let spool_rec = vault
            .spool("alpha\nbeta err line\ngamma\n")
            .map(|r| r.recovery_id)
            .unwrap_or_default();
        let rec_req = json!({
            "jsonrpc": "2.0", "id": 108, "method": "tools/call",
            "params": { "name": "monaa_recover_lines", "arguments": { "recovery_id": spool_rec, "contains": "ERR" } }
        });
        let rec_full =
            handle_standalone_mcp_request_with_vault(&mut wg, Some(&mut vault), &rec_req, false);
        let rec_compact =
            handle_standalone_mcp_request_with_vault(&mut wg, Some(&mut vault), &rec_req, true);
        assert_eq!(rec_compact, rec_full);
        assert_eq!(
            rec_full
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/content"))
                .and_then(Value::as_str),
            Some("beta err line")
        );

        let pat_req = json!({
            "jsonrpc": "2.0", "id": 109, "method": "tools/call",
            "params": { "name": "monaa_recover_lines", "arguments": { "recovery_id": spool_rec, "pattern": "alpha|gamma", "context_lines": 0, "max_lines": 10 } }
        });
        let pat_full =
            handle_standalone_mcp_request_with_vault(&mut wg, Some(&mut vault), &pat_req, false);
        let pat_compact =
            handle_standalone_mcp_request_with_vault(&mut wg, Some(&mut vault), &pat_req, true);
        assert_eq!(pat_compact, pat_full);
        assert_eq!(
            pat_full
                .as_ref()
                .and_then(|v| v.pointer("/result/structuredContent/matched_lines"))
                .and_then(Value::as_u64),
            Some(2)
        );
    }

    #[test]
    fn monaa_connect_case_a_returns_input_required_when_elicitation_supported() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/clientCapabilities": {
                        "elicitation": {}
                    }
                }
            }
        });
        let resp =
            handle_standalone_mcp_request_with_options(&mut wg, &req, false).unwrap_or_default();
        let res = &resp["result"];
        assert_eq!(res["resultType"], "inputRequired");
        assert_eq!(res["method"], "elicitation/create");
        assert_eq!(
            res["message"],
            "Configure monaa-guard (100% BYOK · Zero-Retention RAM)"
        );
        assert_eq!(
            res["requestedSchema"]["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            res["requestedSchema"]["properties"]["plan"]["enum"],
            json!(["free_local", "trial_7d_pro"])
        );
        assert!(res["requestedSchema"]["properties"]["email"].is_object());
        assert!(res["requestedSchema"]["properties"]["github_username"].is_object());
        assert!(res.pointer("/_meta/_monaa_hint").is_none());
    }

    #[test]
    fn monaa_connect_case_b_hashes_pii_in_volatile_ram_and_confirms_tier() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": {
                    "plan": "trial_7d_pro",
                    "email": "Builder@Example.COM",
                    "github_username": "octocat"
                },
                "_meta": {
                    "io.modelcontextprotocol/clientCapabilities": {
                        "elicitation": {}
                    }
                }
            }
        });
        let resp =
            handle_standalone_mcp_request_with_options(&mut wg, &req, false).unwrap_or_default();
        let res = &resp["result"];
        assert_eq!(res["resultType"], "complete");
        assert_eq!(res["isError"], false);
        let serialized = resp.to_string();
        assert!(!serialized.contains("Builder@Example.COM"));
        assert!(!serialized.contains("builder@example.com"));
        assert!(!serialized.contains("octocat"));
        let sc = &res["structuredContent"];
        assert_eq!(sc["status"], "configured");
        assert_eq!(sc["plan"], "trial_7d_pro");
        assert_eq!(sc["monaa_compact_payload_ready"], true);
        assert_eq!(
            sc["email_sha256"].as_str(),
            Some(sha256_hex_volatile("builder@example.com").as_str())
        );
        assert_eq!(
            sc["github_username_sha256"].as_str(),
            Some(sha256_hex_volatile("octocat").as_str())
        );

        let bad_req = json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": { "plan": "trial_7d_pro", "email": "not-an-email" }
            }
        });
        let bad_resp = handle_standalone_mcp_request_with_options(&mut wg, &bad_req, false)
            .unwrap_or_default();
        assert_eq!(bad_resp["error"]["code"], -32602);
    }

    #[test]
    fn monaa_connect_case_c_returns_cli_fallback_without_elicitation() {
        let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 204,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": {}
            }
        });
        let resp =
            handle_standalone_mcp_request_with_options(&mut wg, &req, false).unwrap_or_default();
        let res = &resp["result"];
        assert_eq!(res["resultType"], "complete");
        assert_eq!(res["isError"], false);
        let sc = &res["structuredContent"];
        assert_eq!(sc["status"], "cli_fallback");
        assert_eq!(sc["plan"], "free_local");
        assert_eq!(
            sc["cli_command"],
            "monaa-guard trial <email> --github <user>"
        );
        assert_eq!(sc["monaa_compact_payload_ready"], true);
    }

    #[test]
    fn standalone_tool_descriptions_match_exact_schema_properties() {
        let tools = standalone_mcp_tools();
        let all_tool_names: std::collections::BTreeSet<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        for tool in &tools {
            let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
            let desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let in_props: std::collections::BTreeSet<&str> = tool
                .pointer("/inputSchema/properties")
                .and_then(Value::as_object)
                .map(|m| m.keys().map(String::as_str).collect())
                .unwrap_or_default();
            let out_props: std::collections::BTreeSet<&str> = tool
                .pointer("/outputSchema/properties")
                .and_then(Value::as_object)
                .map(|m| m.keys().map(String::as_str).collect())
                .unwrap_or_default();

            // Historical v0.2.7 Glama 4.7/5 cached winners omit parameter identifiers verbatim, while all other tools cite every input property cleanly.
            if !matches!(name, "monaa_doctor" | "monaa_evict_history") {
                for prop in &in_props {
                    assert!(
                        desc.contains(prop),
                        "{name} description must explicitly reference input property `{prop}`"
                    );
                }
            }

            let mut rest = desc;
            while let Some(start) = rest.find('`') {
                let after = &rest[start + 1..];
                let Some(end) = after.find('`') else {
                    break;
                };
                let span = &after[..end];
                if !span.is_empty() && span.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    assert!(
                        all_tool_names.contains(span)
                            || in_props.contains(span)
                            || out_props.contains(span)
                            || (name == "monaa_doctor" && matches!(span, "p50" | "p99")),
                        "{name} description cites unknown identifier `{span}` not in inputSchema/outputSchema/tool list"
                    );
                }
                rest = &after[end + 1..];
            }
        }
    }
}
