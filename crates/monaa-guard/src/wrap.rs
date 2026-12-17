use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Method, Url};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{watch, Mutex};

use crate::agents_registry::resolve_wrap_executable;
use crate::compactor::compact_text_with_metrics;
use crate::error::{GuardError, ERR_POLICY_DENIED};
use crate::now_epoch_ms;
use crate::policy::{GuardPolicy, LocalWireGuard};
use crate::recovery::scrub_secrets;

const DEFAULT_ANTHROPIC_UPSTREAM: &str = "https://api.anthropic.com";
const DEFAULT_OPENAI_UPSTREAM: &str = "https://api.openai.com/v1";
const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_WRAP_BODY_BYTES: usize = 16 * 1024 * 1024;
const UPSTREAM_TIMEOUT_SECS: u64 = 120;

/// Options controlling `monaa-guard wrap <agent> [-- <cmd...>]`.
#[derive(Debug, Clone)]
pub struct WrapOptions {
    pub agent: String,
    pub cmd_argv: Vec<String>,
    pub anthropic_upstream: Option<String>,
    pub openai_upstream: Option<String>,
}

/// Configuration for the in-process ephemeral HTTP loopback wire shield.
#[derive(Debug, Clone)]
pub struct WrapProxyConfig {
    pub agent: String,
    pub anthropic_upstream: String,
    pub openai_upstream: String,
}

/// Handle to a running ephemeral `127.0.0.1:<port>` loopback wire shield.
pub struct EphemeralWrapProxy {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task_handle: Option<tokio::task::JoinHandle<()>>,
}

impl EphemeralWrapProxy {
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn anthropic_base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port())
    }

    pub fn openai_base_url(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port())
    }

    /// Signals listener termination and awaits socket drop before returning.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task_handle.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
    }
}

impl Drop for EphemeralWrapProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task_handle.take() {
            handle.abort();
        }
    }
}

struct ProxyState {
    agent: String,
    anthropic_upstream: String,
    openai_upstream: String,
    client: Client,
    wire: Mutex<LocalWireGuard>,
}

fn resolve_upstream_url(explicit: Option<&str>, env_key: &str, default_url: &str) -> String {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return raw.trim_end_matches('/').to_string();
    }
    if let Ok(env_val) = std::env::var(env_key) {
        let trimmed = env_val.trim().trim_end_matches('/');
        if !trimmed.is_empty() && Url::parse(trimmed).is_ok() {
            return trimmed.to_string();
        }
    }
    default_url.to_string()
}

/// Starts the ephemeral `127.0.0.1:0` loopback HTTP wire shield & compactor in RAM.
pub async fn start_ephemeral_proxy(
    config: WrapProxyConfig,
) -> Result<EphemeralWrapProxy, GuardError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let local_addr = listener.local_addr()?;

    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(UPSTREAM_TIMEOUT_SECS))
        .build()
        .map_err(|e| GuardError::Config(format!("failed building HTTP client: {e}")))?;

    let state = Arc::new(ProxyState {
        agent: config.agent,
        anthropic_upstream: config.anthropic_upstream.trim_end_matches('/').to_string(),
        openai_upstream: config.openai_upstream.trim_end_matches('/').to_string(),
        client,
        wire: Mutex::new(LocalWireGuard::new(GuardPolicy::default(), now_epoch_ms())),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        drop(listener);
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let conn_state = Arc::clone(&state);
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, conn_state).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(EphemeralWrapProxy {
        local_addr,
        shutdown_tx,
        task_handle: Some(handle),
    })
}

/// Runs `monaa-guard wrap <agent> [-- <cmd...>]` and returns the child exit status.
pub async fn run_wrap(options: WrapOptions) -> ExitCode {
    let agent = options.agent.trim().to_string();
    if agent.is_empty() {
        eprintln!("wrap requires an <agent> identifier or executable name");
        return ExitCode::FAILURE;
    }

    let anthropic_upstream = resolve_upstream_url(
        options.anthropic_upstream.as_deref(),
        "ANTHROPIC_BASE_URL",
        DEFAULT_ANTHROPIC_UPSTREAM,
    );
    let openai_upstream = resolve_upstream_url(
        options.openai_upstream.as_deref(),
        "OPENAI_BASE_URL",
        DEFAULT_OPENAI_UPSTREAM,
    );

    let proxy = match start_ephemeral_proxy(WrapProxyConfig {
        agent: agent.clone(),
        anthropic_upstream,
        openai_upstream,
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("monaa-guard wrap failed to bind loopback proxy: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (program, args): (String, Vec<String>) = if options.cmd_argv.is_empty() {
        (resolve_wrap_executable(&agent), Vec::new())
    } else {
        (options.cmd_argv[0].clone(), options.cmd_argv[1..].to_vec())
    };

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .env("ANTHROPIC_BASE_URL", proxy.anthropic_base_url())
        .env("OPENAI_BASE_URL", proxy.openai_base_url())
        .env("MONAA_WRAPPED_AGENT", &agent)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let spawn_res = cmd.spawn();
    let exit_code = match spawn_res {
        Ok(mut child) => match child.wait().await {
            Ok(status) => {
                if status.success() {
                    ExitCode::SUCCESS
                } else {
                    let raw = status.code().unwrap_or(1);
                    let byte = u8::try_from(raw.clamp(1, 255)).unwrap_or(1);
                    ExitCode::from(byte)
                }
            }
            Err(e) => {
                eprintln!("monaa-guard wrap error waiting for `{program}`: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!(
                "monaa-guard wrap failed spawning `{program}`: {e} (pass `-- <command> [args...]` to wrap an explicit binary)"
            );
            ExitCode::FAILURE
        }
    };

    proxy.shutdown().await;
    exit_code
}

async fn handle_connection(stream: TcpStream, state: Arc<ProxyState>) -> Result<(), GuardError> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let first_n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut req_line))
        .await
        .map_err(|_| GuardError::Config("timed out reading HTTP request line".to_string()))??;
    if first_n == 0 {
        return Ok(());
    }

    let trimmed_line = req_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_line.split_whitespace();
    let Some(method_str) = parts.next() else {
        return write_json_response(
            reader.into_inner(),
            400,
            "Bad Request",
            &json!({"error": {"code": -32600, "message": "malformed HTTP request line"}}),
        )
        .await;
    };
    let Some(target) = parts.next() else {
        return write_json_response(
            reader.into_inner(),
            400,
            "Bad Request",
            &json!({"error": {"code": -32600, "message": "missing HTTP request target"}}),
        )
        .await;
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    for _ in 0..MAX_HEADER_COUNT {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            return write_json_response(
                reader.into_inner(),
                431,
                "Request Header Fields Too Large",
                &json!({"error": {"code": -32600, "message": "header line too large"}}),
            )
            .await;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        read_chunked_body(&mut reader).await?
    } else if let Some(len_str) = headers.get("content-length") {
        let len = len_str
            .parse::<usize>()
            .map_err(|_| GuardError::Config("invalid Content-Length header".to_string()))?;
        if len > MAX_WRAP_BODY_BYTES {
            return write_json_response(
                reader.into_inner(),
                413,
                "Payload Too Large",
                &json!({"error": {"code": -32600, "message": "request body exceeds 16 MiB bound"}}),
            )
            .await;
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    let mut stream = reader.into_inner();
    if method_str.eq_ignore_ascii_case("GET") && target == "/health" {
        return write_json_response(
            stream,
            200,
            "OK",
            &json!({
                "ok": true,
                "mode": "ephemeral-wrap",
                "agent": state.agent,
                "version": env!("CARGO_PKG_VERSION")
            }),
        )
        .await;
    }

    let mut forward_body = body;
    if !forward_body.is_empty() {
        if let Ok(mut parsed) = serde_json::from_slice::<Value>(&forward_body) {
            if let Some(reason) = inspect_wire_payload(&state, &parsed).await {
                return write_json_response(
                    stream,
                    403,
                    "Forbidden",
                    &json!({
                        "error": {
                            "code": ERR_POLICY_DENIED,
                            "type": "monaa_guard_wire_shield",
                            "message": reason
                        }
                    }),
                )
                .await;
            }
            if compact_llm_payload_in_ram(&mut parsed) {
                if let Ok(serialized) = serde_json::to_vec(&parsed) {
                    forward_body = serialized;
                }
            }
        }
    }

    let upstream_url = resolve_target_url(&state, target, &headers);
    let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
        return write_json_response(
            stream,
            405,
            "Method Not Allowed",
            &json!({"error": {"code": -32601, "message": "unsupported HTTP method"}}),
        )
        .await;
    };

    let mut req_builder = state.client.request(method, &upstream_url);
    for (k, v) in &headers {
        if matches!(
            k.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "accept-encoding"
        ) {
            continue;
        }
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    if !forward_body.is_empty() {
        req_builder = req_builder.body(forward_body);
    }

    match req_builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| GuardError::CloudUnavailable(format!("upstream read failed: {e}")))?;
            write_raw_response(
                &mut stream,
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                &content_type,
                &bytes,
            )
            .await
        }
        Err(e) => {
            write_json_response(
                stream,
                502,
                "Bad Gateway",
                &json!({
                    "error": {
                        "code": -32603,
                        "type": "upstream_unreachable",
                        "message": format!("monaa-guard wrap upstream failure: {e}")
                    }
                }),
            )
            .await
        }
    }
}

async fn read_chunked_body<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, GuardError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).await?;
        if n == 0 {
            break;
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| GuardError::Config("invalid HTTP chunk size".to_string()))?;
        if size == 0 {
            // Drain trailer lines up to empty line.
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer).await?;
                if tn == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(size) > MAX_WRAP_BODY_BYTES {
            return Err(GuardError::Config(
                "chunked HTTP request exceeds 16 MiB bound".to_string(),
            ));
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        out.extend_from_slice(&chunk);

        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

fn resolve_target_url(
    state: &ProxyState,
    target: &str,
    headers: &HashMap<String, String>,
) -> String {
    let clean_path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    let is_anthropic = headers.contains_key("x-api-key")
        || headers.contains_key("anthropic-version")
        || clean_path.starts_with("/v1/messages")
        || clean_path.starts_with("/v1/complete");

    if is_anthropic {
        format!("{}{}", state.anthropic_upstream, clean_path)
    } else if state.openai_upstream.ends_with("/v1")
        && (clean_path == "/v1" || clean_path.starts_with("/v1/"))
    {
        let stripped = clean_path.strip_prefix("/v1").unwrap_or("");
        format!("{}{}", state.openai_upstream, stripped)
    } else {
        format!("{}{}", state.openai_upstream, clean_path)
    }
}

async fn inspect_wire_payload(state: &ProxyState, payload: &Value) -> Option<String> {
    let now_ms = now_epoch_ms();
    let mut guard = state.wire.lock().await;
    inspect_value_recursive(&mut guard, now_ms, payload, 0)
}

fn inspect_value_recursive(
    wire: &mut LocalWireGuard,
    now_ms: u64,
    val: &Value,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    match val {
        Value::Array(items) => {
            for item in items {
                if let Some(reason) = inspect_value_recursive(wire, now_ms, item, depth + 1) {
                    return Some(reason);
                }
            }
            None
        }
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("tool_use") {
                let name = map.get("name").and_then(Value::as_str).unwrap_or("tool");
                if let Some(input) = map.get("input") {
                    if let Some(reason) = check_tool_args(wire, now_ms, name, input) {
                        return Some(reason);
                    }
                }
            }
            if let Some(tool_calls) = map.get("tool_calls").and_then(Value::as_array) {
                for call in tool_calls {
                    if let Some(func) = call.get("function").and_then(Value::as_object) {
                        let name = func
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("function");
                        if let Some(args) = func.get("arguments") {
                            let parsed_opt = args
                                .as_str()
                                .and_then(|s| serde_json::from_str::<Value>(s).ok());
                            let eff = parsed_opt.as_ref().unwrap_or(args);
                            if let Some(reason) = check_tool_args(wire, now_ms, name, eff) {
                                return Some(reason);
                            }
                        }
                    }
                }
            }
            for child in map.values() {
                if let Some(reason) = inspect_value_recursive(wire, now_ms, child, depth + 1) {
                    return Some(reason);
                }
            }
            None
        }
        _ => None,
    }
}

fn check_tool_args(
    wire: &mut LocalWireGuard,
    now_ms: u64,
    tool_name: &str,
    args: &Value,
) -> Option<String> {
    let cmd = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .and_then(Value::as_str);
    let path = args
        .get("path")
        .or_else(|| args.get("file_path"))
        .or_else(|| args.get("target_file"))
        .and_then(Value::as_str);

    let finding = wire.audit_command_safety(now_ms, tool_name, cmd, path);
    if !finding.allowed {
        return Some(format!("{}: {}", finding.rule_id, finding.reason));
    }
    if let Err(err) = wire.evaluate_hook_tool_input(now_ms, tool_name, args) {
        return Some(err.to_string());
    }
    None
}

fn compact_llm_payload_in_ram(payload: &mut Value) -> bool {
    compact_value_recursive(payload, 0)
}

fn compact_value_recursive(val: &mut Value, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let mut changed = false;
    match val {
        Value::Array(items) => {
            for item in items {
                if compact_value_recursive(item, depth + 1) {
                    changed = true;
                }
            }
        }
        Value::Object(map) => {
            let is_tool_result = map.get("type").and_then(Value::as_str) == Some("tool_result")
                || map.get("role").and_then(Value::as_str) == Some("tool");
            if is_tool_result {
                if let Some(content) = map.get_mut("content") {
                    if let Some(raw) = content.as_str() {
                        if let Some(compacted) = compact_if_beneficial(raw) {
                            *content = Value::String(compacted);
                            changed = true;
                        }
                    } else if compact_tool_content_blocks(content) {
                        changed = true;
                    }
                }
            }
            for child in map.values_mut() {
                if compact_value_recursive(child, depth + 1) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

fn compact_tool_content_blocks(content: &mut Value) -> bool {
    let Some(blocks) = content.as_array_mut() else {
        return false;
    };
    let mut changed = false;
    for block in blocks {
        if let Some(text_val) = block.get_mut("text") {
            if let Some(raw) = text_val.as_str() {
                if let Some(compacted) = compact_if_beneficial(raw) {
                    *text_val = Value::String(compacted);
                    changed = true;
                }
            }
        }
    }
    changed
}

fn compact_if_beneficial(raw: &str) -> Option<String> {
    if raw.len() < 256 {
        let (scrubbed, hits) = scrub_secrets(raw);
        return (hits > 0).then_some(scrubbed);
    }
    let (compacted, metrics) = compact_text_with_metrics(raw);
    let (scrubbed, hits) = scrub_secrets(&compacted);
    if (metrics.bytes_saved > 0 || hits > 0) && scrubbed.len() <= raw.len() {
        Some(scrubbed)
    } else {
        None
    }
}

async fn write_json_response(
    mut stream: TcpStream,
    status_code: u16,
    reason: &str,
    body: &Value,
) -> Result<(), GuardError> {
    let bytes = serde_json::to_vec(body)
        .map_err(|e| GuardError::Config(format!("failed serializing HTTP JSON response: {e}")))?;
    write_raw_response(&mut stream, status_code, reason, "application/json", &bytes).await
}

async fn write_raw_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), GuardError> {
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Monaa-Guard: wrap-loopback\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}
