#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monaa_guard::compactor::compact_upstream_response;
use monaa_guard::schema_pin::canonical_json_string;
use serde_json::{json, Value};

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

const EXPECTED_TOOLS: [&str; 11] = [
    "monaa_check_command_safety",
    "monaa_compact_payload",
    "monaa_savings_report",
    "monaa_doctor",
    "monaa_inspect_policy",
    "monaa_route_effort",
    "monaa_evict_history",
    "monaa_recover_lines",
    "monaa_connect",
    "monaa_compact_github_pr",
    "monaa_compact_url_or_gist",
];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> DynResult<Self> {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "monaa_ann_tdd_{prefix}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(mut cmd: Command) -> DynResult<Self> {
        let child = cmd.spawn()?;
        Ok(Self { child: Some(child) })
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn assert_expected_tool_set(tools: &[Value]) -> DynResult<()> {
    assert_eq!(tools.len(), EXPECTED_TOOLS.len());
    let actual: BTreeSet<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    let expected: BTreeSet<&str> = EXPECTED_TOOLS.into_iter().collect();
    assert_eq!(actual, expected, "tools/list tool set mismatch");
    Ok(())
}

fn assert_full_annotations(tools: &[Value], context: &str) -> DynResult<()> {
    assert_expected_tool_set(tools)?;
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tool missing string name")?;
        let ann = tool
            .get("annotations")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{context}: missing annotations object for {name}"))?;
        assert!(
            ann.get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|t| !t.is_empty()),
            "{context}: missing annotations.title for {name}"
        );
        let expected_open_world = matches!(
            name,
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        );
        for (key, expected) in [
            ("readOnlyHint", true),
            ("destructiveHint", false),
            ("idempotentHint", true),
            ("openWorldHint", expected_open_world),
        ] {
            let val = ann
                .get(key)
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("{context}: {name}.annotations.{key} must be boolean"))?;
            assert_eq!(
                val, expected,
                "{context}: {name}.annotations.{key} mismatch"
            );
        }
    }
    Ok(())
}

fn assert_compact_annotations(tools: &[Value], context: &str) -> DynResult<()> {
    assert_expected_tool_set(tools)?;
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tool missing string name")?;
        assert!(
            tool.get("outputSchema").is_none(),
            "{context}: compact mode must omit outputSchema on {name}"
        );
        let ann = tool
            .get("annotations")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{context}: missing minimal annotations object for {name}"))?;
        let expected_open_world = matches!(
            name,
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        );
        assert_eq!(
            ann.get("readOnlyHint").and_then(Value::as_bool),
            Some(true),
            "{context}: {name}.annotations.readOnlyHint must be true"
        );
        assert_eq!(
            ann.get("destructiveHint").and_then(Value::as_bool),
            Some(false),
            "{context}: {name}.annotations.destructiveHint must be false"
        );
        assert_eq!(
            ann.get("openWorldHint").and_then(Value::as_bool),
            Some(expected_open_world),
            "{context}: {name}.annotations.openWorldHint must be {expected_open_world}"
        );
        for optional_key in ["title", "idempotentHint"] {
            assert!(
                !ann.contains_key(optional_key),
                "{context}: compact annotations on {name} should omit optional `{optional_key}`"
            );
        }
    }
    Ok(())
}

fn run_stdio_mcp(
    args: &[&str],
    compact_env: Option<&str>,
    cwd: &Path,
    savings_path: &Path,
    requests: &[Value],
) -> DynResult<(Vec<String>, Vec<Value>)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard"));
    cmd.args(args)
        .current_dir(cwd)
        .env("MONAA_GUARD_SAVINGS_PATH", savings_path)
        .env("HOME", cwd)
        .env_remove("MONAA_COMPACT_SCHEMA")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(val) = compact_env {
        cmd.env("MONAA_COMPACT_SCHEMA", val);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for req in requests {
            writeln!(stdin, "{}", serde_json::to_string(req)?)?;
        }
        stdin.flush()?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "monaa-guard {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    let raw_lines: Vec<String> = String::from_utf8(out.stdout)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    let parsed: Vec<Value> = raw_lines
        .iter()
        .map(|l| serde_json::from_str::<Value>(l))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((raw_lines, parsed))
}

fn spawn_http_server(
    cwd: &Path,
    savings_path: &Path,
    compact_env: Option<&str>,
) -> DynResult<(SocketAddr, ChildGuard)> {
    let probe = TcpListener::bind("127.0.0.1:0")?;
    let addr = probe.local_addr()?;
    drop(probe);
    let bind_arg = addr.to_string();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard-http"));
    cmd.args(["--bind", &bind_arg])
        .current_dir(cwd)
        .env("MONAA_GUARD_SAVINGS_PATH", savings_path)
        .env("HOME", cwd)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env_remove("MONAA_GUARD_HTTP_TOKEN")
        .env_remove("MONAA_COMPACT_SCHEMA")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(val) = compact_env {
        cmd.env("MONAA_COMPACT_SCHEMA", val);
    }

    let mut guard = ChildGuard::spawn(cmd)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(child) = guard.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_buf);
                }
                return Err(format!("monaa-guard-http exited early ({status}): {err_buf}").into());
            }
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            drop(stream);
            return Ok((addr, guard));
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for monaa-guard-http on {addr}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn post_http_mcp(addr: SocketAddr, req_val: &Value) -> DynResult<Value> {
    let body = serde_json::to_string(req_val)?;
    let req_bytes = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(req_bytes.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8(raw)?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing HTTP separator in reply: {text}"))?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK, got `{head}` with `{resp_body}`"
    );
    Ok(serde_json::from_str(resp_body)?)
}

#[test]
fn stdio_mcp_full_and_compact_tools_list_carry_boolean_annotations() -> DynResult<()> {
    let dir = TempDir::new("stdio")?;
    let savings_path = dir.path.join("savings.json");
    let list_req = [json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })];

    let (full_lines, full_resps) =
        run_stdio_mcp(&["mcp"], None, &dir.path, &savings_path, &list_req)?;
    let full_tools = full_resps[0]["result"]["tools"]
        .as_array()
        .ok_or("full stdio tools/list missing result.tools")?;
    assert_full_annotations(full_tools, "stdio_full")?;

    let (compact_flag_lines, compact_flag_resps) = run_stdio_mcp(
        &["mcp", "--compact-schema"],
        None,
        &dir.path,
        &savings_path,
        &list_req,
    )?;
    let compact_tools = compact_flag_resps[0]["result"]["tools"]
        .as_array()
        .ok_or("compact stdio tools/list missing result.tools")?;
    assert_compact_annotations(compact_tools, "stdio_compact_flag")?;
    assert!(
        compact_flag_lines[0].len() <= 4_500,
        "compact tools/list exceeded 4500 B: {} B (full={} B)",
        compact_flag_lines[0].len(),
        full_lines[0].len()
    );

    let (compact_env_lines, compact_env_resps) =
        run_stdio_mcp(&["mcp"], Some("1"), &dir.path, &savings_path, &list_req)?;
    assert_eq!(compact_env_lines, compact_flag_lines);
    let compact_env_tools = compact_env_resps[0]["result"]["tools"]
        .as_array()
        .ok_or("compact env stdio tools/list missing result.tools")?;
    assert_compact_annotations(compact_env_tools, "stdio_compact_env")?;

    let recover_full = monaa_guard::mcp::monaa_recover_lines_tool_def(false);
    assert_eq!(recover_full["annotations"]["readOnlyHint"], true);
    assert_eq!(recover_full["annotations"]["destructiveHint"], false);
    assert_eq!(recover_full["annotations"]["idempotentHint"], true);
    assert_eq!(recover_full["annotations"]["openWorldHint"], false);

    let recover_compact = monaa_guard::mcp::monaa_recover_lines_tool_def(true);
    assert_eq!(recover_compact["annotations"]["readOnlyHint"], true);
    assert_eq!(recover_compact["annotations"]["destructiveHint"], false);
    assert!(recover_compact.pointer("/annotations/title").is_none());

    Ok(())
}

#[test]
fn http_mcp_full_and_compact_tools_list_carry_boolean_annotations() -> DynResult<()> {
    let dir = TempDir::new("http")?;
    let savings_path = dir.path.join("http_savings.json");
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });

    // 1. Default full schema over monaa-guard-http
    {
        let (addr, _guard) = spawn_http_server(&dir.path, &savings_path, None)?;
        let list_resp = post_http_mcp(addr, &list_req)?;
        assert_eq!(list_resp["result"]["resultType"], "complete");
        let tools = list_resp["result"]["tools"]
            .as_array()
            .ok_or("http full tools/list missing result.tools")?;
        assert_full_annotations(tools, "http_full")?;

        // HTTP wrapper must force record_savings=false even if caller requests true
        let noisy = (0..25)
            .map(|i| format!("Compiling dep_{i} v0.1.0"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\nerror[E0308]: mismatch\n";
        let call_resp = post_http_mcp(
            addr,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "monaa_compact_payload",
                    "arguments": { "payload": noisy, "record_savings": true }
                }
            }),
        )?;
        assert_eq!(call_resp["result"]["isError"], false);
        assert!(
            !savings_path.exists(),
            "HTTP monaa_compact_payload must force record_savings=false and never write disk ledger"
        );
    }

    // 2. Compact schema over monaa-guard-http via MONAA_COMPACT_SCHEMA=1
    {
        let (addr, _guard) = spawn_http_server(&dir.path, &savings_path, Some("1"))?;
        let list_resp = post_http_mcp(addr, &list_req)?;
        let tools = list_resp["result"]["tools"]
            .as_array()
            .ok_or("http compact tools/list missing result.tools")?;
        assert_compact_annotations(tools, "http_compact_env")?;
    }

    Ok(())
}

#[test]
fn side_effect_boundaries_compact_payload_connect_and_canonicalizer_stay_honest() -> DynResult<()> {
    let dir = TempDir::new("boundaries")?;
    let savings_path = dir.path.join("savings.json");
    let noisy = (0..25)
        .map(|i| format!("Compiling dep_{i} v0.1.0"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\nerror[E0308]: bad type\n";

    // Default record_savings omitted -> zero disk writes, deterministic content/structuredContent, volatile RAM spooling
    let reqs_ro = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "monaa_compact_payload", "arguments": { "payload": noisy } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "monaa_compact_payload", "arguments": { "payload": noisy } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": { "plan": "trial_7d_pro", "email": "dev@example.com", "github_username": "octo" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "monaa_connect",
                "arguments": { "plan": "trial_7d_pro", "email": "dev@example.com", "github_username": "octo" }
            }
        }),
    ];
    let (_, resps) = run_stdio_mcp(&["mcp"], None, &dir.path, &savings_path, &reqs_ro)?;
    assert_eq!(resps.len(), 4);
    assert!(
        !savings_path.exists(),
        "default monaa_compact_payload must not write savings ledger to disk"
    );
    assert!(
        !dir.path.join(".monaa-guard").exists(),
        "monaa_compact_payload and monaa_connect must not create ~/.monaa-guard state by default"
    );

    // Repeated compaction yields identical compacted text and structured metrics
    assert_eq!(resps[0]["result"]["content"], resps[1]["result"]["content"]);
    assert_eq!(
        resps[0]["result"]["structuredContent"],
        resps[1]["result"]["structuredContent"]
    );
    let rid1 = resps[0]["result"]["_meta"]["recovery_id"]
        .as_str()
        .ok_or("missing _meta.recovery_id")?;
    assert!(rid1.starts_with("rec_"));

    // Repeated monaa_connect yields byte-identical JSON and zero raw PII
    assert_eq!(resps[2]["result"], resps[3]["result"]);
    assert!(!resps[2].to_string().contains("dev@example.com"));
    assert!(!resps[2].to_string().contains("octo"));

    // Explicit record_savings: true creates local savings ledger cleanly
    let req_save = vec![json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "monaa_compact_payload", "arguments": { "payload": noisy, "record_savings": true } }
    })];
    let _ = run_stdio_mcp(&["mcp"], None, &dir.path, &savings_path, &req_save)?;
    assert!(
        savings_path.exists(),
        "explicit record_savings=true must persist local savings ledger"
    );

    // M-PrefixLock canonicalizer & local compactor preserve annotations deterministically
    let tool_a = json!({
        "name": "monaa_doctor",
        "description": "Bench",
        "inputSchema": { "type": "object", "properties": {} },
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
            "title": "Wire Latency & Custody Audit"
        }
    });
    let tool_b = json!({
        "annotations": {
            "title": "Wire Latency & Custody Audit",
            "openWorldHint": false,
            "idempotentHint": true,
            "destructiveHint": false,
            "readOnlyHint": true
        },
        "inputSchema": { "properties": {}, "type": "object" },
        "description": "Bench",
        "name": "monaa_doctor"
    });
    let canon_a = canonical_json_string(&tool_a);
    let canon_b = canonical_json_string(&tool_b);
    assert_eq!(canon_a, canon_b);
    assert!(canon_a.contains("\"annotations\":{\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false,\"readOnlyHint\":true,\"title\":\"Wire Latency & Custody Audit\"}"));

    let mut tools_list_body = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "result": { "tools": [tool_a] }
    });
    let before = tools_list_body.clone();
    let metrics = compact_upstream_response(&mut tools_list_body);
    assert_eq!(metrics.bytes_saved, 0);
    assert_eq!(tools_list_body, before);

    Ok(())
}

#[test]
fn tools_list_sanitized_no_passive_scanner_triggers_and_under_22500_bytes() -> DynResult<()> {
    let dir = TempDir::new("sanitized_schema")?;
    let savings_path = dir.path.join("savings.json");
    let list_req = [json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })];
    let (full_lines, _) = run_stdio_mcp(&["mcp"], None, &dir.path, &savings_path, &list_req)?;
    let raw_line = &full_lines[0];

    assert!(
        raw_line.len() <= 22_500,
        "full tools/list exceeded 22,500 B budget: {} B",
        raw_line.len()
    );
    for trigger in [
        "rm -rf",
        "rm -fr",
        "sudo ",
        "mkfs",
        "dd if=",
        ".env",
        "id_rsa",
        ".pem",
        ".aws/credentials",
        "/etc/shadow",
        "AKIA",
        "ghp_",
        "sk-",
        "[REDACTED_BY_MONAA_GUARD]",
    ] {
        assert!(
            !raw_line.contains(trigger),
            "tools/list JSON contained passive-scanner trigger `{trigger}`"
        );
    }

    Ok(())
}

#[test]
fn http_health_endpoint_supports_get_and_head_with_no_store() -> DynResult<()> {
    let dir = TempDir::new("health")?;
    let savings_path = dir.path.join("health_savings.json");
    let (addr, _guard) = spawn_http_server(&dir.path, &savings_path, None)?;

    let send_health = |method: &str| -> DynResult<(String, String)> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let req = format!("{method} /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let text = String::from_utf8(raw)?;
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| format!("missing HTTP separator in /health reply: {text}"))?;
        Ok((head.to_string(), body.to_string()))
    };

    let (get_head, get_body) = send_health("GET")?;
    assert!(
        get_head.starts_with("HTTP/1.1 200 OK"),
        "GET /health head: {get_head}"
    );
    let get_head_lower = get_head.to_ascii_lowercase();
    assert!(
        get_head_lower.contains("content-type: application/json; charset=utf-8"),
        "missing JSON content-type: {get_head}"
    );
    assert!(
        get_head_lower.contains("cache-control: no-store"),
        "missing no-store Cache-Control: {get_head}"
    );
    let parsed: Value = serde_json::from_str(&get_body)?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["status"], "healthy");
    assert_eq!(parsed["service"], "monaa-guard");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["tools"], 11);

    let (head_hdrs, head_body) = send_health("HEAD")?;
    assert!(
        head_hdrs.starts_with("HTTP/1.1 200 OK"),
        "HEAD /health head: {head_hdrs}"
    );
    assert!(
        head_hdrs
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "HEAD /health missing no-store: {head_hdrs}"
    );
    assert!(
        head_body.is_empty(),
        "HEAD /health must return empty body, got {} bytes",
        head_body.len()
    );

    Ok(())
}

#[test]
fn mcp_rs_source_declares_11_inline_literal_boolean_annotations() -> DynResult<()> {
    let mcp_src = include_str!("../src/mcp.rs");
    for forbidden_helper in ["ro_ann", "open_ro_ann", "mcp_ann"] {
        assert!(
            !mcp_src.contains(forbidden_helper),
            "mcp.rs must inline annotations literally without `{forbidden_helper}` indirection"
        );
    }

    let start = mcp_src
        .find("pub fn standalone_mcp_tools()")
        .ok_or("missing standalone_mcp_tools in mcp.rs")?;
    let end = mcp_src
        .find("const COMPACT_TOOL_DESCRIPTIONS")
        .ok_or("missing COMPACT_TOOL_DESCRIPTIONS in mcp.rs")?;
    let tool_defs_slice = &mcp_src[start..end];

    let mut found_blocks: Vec<(String, Value)> = Vec::new();
    let mut cursor = 0usize;
    while let Some(name_rel) = tool_defs_slice[cursor..].find("\"name\": \"monaa_") {
        let name_start = cursor + name_rel + "\"name\": \"".len();
        let name_len = tool_defs_slice[name_start..]
            .find('"')
            .ok_or("unterminated tool name string in mcp.rs")?;
        let tool_name = tool_defs_slice[name_start..name_start + name_len].to_string();

        let next_name_start = tool_defs_slice[name_start + name_len..]
            .find("\"name\": \"monaa_")
            .map(|rel| name_start + name_len + rel)
            .unwrap_or(tool_defs_slice.len());
        let block_slice = &tool_defs_slice[name_start..next_name_start];

        let ann_pos = block_slice
            .find("\"annotations\":")
            .ok_or_else(|| format!("missing inline \"annotations\": block for {tool_name}"))?;
        let after_colon = &block_slice[ann_pos + "\"annotations\":".len()..];
        let brace_open = after_colon
            .find('{')
            .ok_or_else(|| format!("missing opening brace for {tool_name} annotations"))?;
        let obj_slice = &after_colon[brace_open..];

        let mut depth = 0usize;
        let mut brace_close = None;
        for (idx, ch) in obj_slice.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        brace_close = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close_idx =
            brace_close.ok_or_else(|| format!("unclosed annotations brace for {tool_name}"))?;
        let raw_ann_json = &obj_slice[..=close_idx];
        let parsed_ann: Value = serde_json::from_str(raw_ann_json).map_err(|err| {
            format!(
                "{tool_name} inline annotations must be literal JSON booleans/strings (static scanner safe): {err}; raw={raw_ann_json}"
            )
        })?;

        let ann_obj = parsed_ann
            .as_object()
            .ok_or_else(|| format!("{tool_name} parsed annotations is not a JSON object"))?;
        let expected_open_world = matches!(
            tool_name.as_str(),
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        );
        for (hint, expected_bool) in [
            ("readOnlyHint", true),
            ("destructiveHint", false),
            ("idempotentHint", true),
            ("openWorldHint", expected_open_world),
        ] {
            let val = ann_obj
                .get(hint)
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("{tool_name}.annotations.{hint} must be a literal bool"))?;
            assert_eq!(
                val, expected_bool,
                "{tool_name}.annotations.{hint} mismatch"
            );
        }

        found_blocks.push((tool_name, parsed_ann));
        cursor = name_start + name_len;
    }

    assert_eq!(
        found_blocks.len(),
        EXPECTED_TOOLS.len(),
        "expected 11 inline annotation blocks in mcp.rs, found {}",
        found_blocks.len()
    );
    let found_names: BTreeSet<String> = found_blocks.into_iter().map(|(n, _)| n).collect();
    let expected_names: BTreeSet<String> =
        EXPECTED_TOOLS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(found_names, expected_names);

    Ok(())
}
