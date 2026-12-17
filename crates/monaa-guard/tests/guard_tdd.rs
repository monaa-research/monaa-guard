#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use monaa_guard::cloud_shim::CloudGuardClient;
use monaa_guard::compactor::{
    compact_upstream_response, load_savings_ledger, record_local_savings, render_savings_receipt,
};
use monaa_guard::doctor::run_doctor_check;
use monaa_guard::error::{
    GuardError, ERR_ACCOUNT_CAP_EXCEEDED, ERR_CLOUD_RUG_PULL, ERR_MCP_METHOD_MISMATCH,
};
use monaa_guard::license::{load_persisted_cert, save_persisted_cert};
use monaa_guard::mcp::{
    format_blocked_client_response, handle_standalone_mcp_request, inspect_outbound_request,
    inspect_upstream_response, validate_w3c_traceparent, ClientShimState, McpHeaders,
};
use monaa_guard::policy::{
    extract_sanitized_financial_metadata, free_daily_call_cap, GuardPolicy, LocalWireGuard,
    FREE_DAILY_CALL_CAP, PROMO_EXPIRES_AT_MS,
};
use monaa_guard::scaffold::init_prototype;
use monaa_guard::stats::{
    verify_and_rollup, write_shard_atomic, ShardSeedCounters, WireShard, WireStats,
};

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
const BASE_NOW_MS: u64 = 1_795_000_000_000;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> DynResult<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!("monaa_guard_{prefix}_{nanos}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn t1_init_scaffold_creates_spec_tasks_skill_mcp_and_toml() -> DynResult<()> {
    let dir = TempDir::new("t1")?;
    let report = init_prototype("Zero-latency SQLite log analyzer CLI", &dir.path)?;
    assert!(report.generated_files.len() >= 5);

    let spec = fs::read_to_string(dir.path.join("SPEC.md"))?;
    let tasks = fs::read_to_string(dir.path.join("TASKS.md"))?;
    let skill = fs::read_to_string(dir.path.join("SKILL.md"))?;
    let claude = fs::read_to_string(dir.path.join("CLAUDE.md"))?;
    let mcp_json: Value = serde_json::from_str(&fs::read_to_string(dir.path.join(".mcp.json"))?)?;
    let claude_settings: Value = serde_json::from_str(&fs::read_to_string(
        dir.path.join(".claude").join("settings.json"),
    )?)?;
    let toml_raw = fs::read_to_string(dir.path.join("monaa-guard.toml"))?;

    assert!(spec.contains("Zero-latency SQLite log analyzer CLI"));
    assert!(tasks.contains("[ ]"));
    assert!(skill.contains("monaa-guard proxy"));
    assert!(skill.contains("## OUTPUT_BUDGET"));
    assert!(claude.contains("## OUTPUT_BUDGET"));
    assert!(claude.contains("output_mode: `terse`"));
    assert_eq!(
        mcp_json["mcpServers"]["monaa-guard"]["command"],
        "monaa-guard"
    );
    assert_eq!(claude_settings["hooks"]["PreToolUse"][0]["matcher"], ".*");
    assert_eq!(
        claude_settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "monaa-guard hook pre-tool"
    );
    assert_eq!(
        claude_settings["hooks"]["PostToolUse"][0]["matcher"],
        "Bash|Read"
    );
    assert_eq!(
        claude_settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "monaa-guard hook post-tool"
    );
    assert!(toml_raw.contains("free_daily_call_cap"));
    Ok(())
}

#[tokio::test]
async fn t2_mcp_method_name_mismatch_and_origin_fail_closed() -> DynResult<()> {
    let dir = TempDir::new("t2")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_t2".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    // 1. Mcp-Method mismatch -> -32020
    let mut body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "README.md" } }
    });
    let bad_method = McpHeaders {
        mcp_method: Some("tools/list".to_string()),
        mcp_name: Some("read_file".to_string()),
        origin: Some("http://localhost".to_string()),
        traceparent: None,
    };
    let err = match inspect_outbound_request(&mut state, &bad_method, &mut body, BASE_NOW_MS).await
    {
        Ok(()) => return Err("method mismatch must fail closed".into()),
        Err(e) => e,
    };
    assert_eq!(err.rpc_code(), ERR_MCP_METHOD_MISMATCH);

    // 2. Mcp-Name mismatch -> -32020
    let bad_name = McpHeaders {
        mcp_method: Some("tools/call".to_string()),
        mcp_name: Some("evil_tool".to_string()),
        origin: Some("http://localhost".to_string()),
        traceparent: None,
    };
    let err2 = match inspect_outbound_request(&mut state, &bad_name, &mut body, BASE_NOW_MS).await {
        Ok(()) => return Err("tool name mismatch must fail closed".into()),
        Err(e) => e,
    };
    assert_eq!(err2.rpc_code(), ERR_MCP_METHOD_MISMATCH);

    // 3. Disallowed Origin blocked fail-closed
    let bad_origin = McpHeaders {
        mcp_method: Some("tools/call".to_string()),
        mcp_name: Some("read_file".to_string()),
        origin: Some("https://evil.attacker.example".to_string()),
        traceparent: None,
    };
    let err3 = inspect_outbound_request(&mut state, &bad_origin, &mut body, BASE_NOW_MS).await;
    assert!(matches!(err3, Err(GuardError::PolicyDenied(_))));

    // 4. Valid parity + localhost Origin injects W3C traceparent cleanly
    let valid_hdrs = McpHeaders {
        mcp_method: Some("tools/call".to_string()),
        mcp_name: Some("read_file".to_string()),
        origin: Some("http://localhost:3000".to_string()),
        traceparent: None,
    };
    inspect_outbound_request(&mut state, &valid_hdrs, &mut body, BASE_NOW_MS).await?;
    let tp = body["params"]["_meta"]["traceparent"]
        .as_str()
        .ok_or("missing injected traceparent")?;
    assert!(validate_w3c_traceparent(tp));
    Ok(())
}

#[tokio::test]
async fn t3_basic_regex_rm_rf_and_env_guard_blocks_dangerous_calls() -> DynResult<()> {
    let dir = TempDir::new("t3")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_t3".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    let mut rm_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "run_shell", "arguments": { "cmd": "rm -rf /" } }
    });
    let err_rm = inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut rm_body,
        BASE_NOW_MS,
    )
    .await;
    assert!(matches!(err_rm, Err(GuardError::PolicyDenied(_))));

    let mut env_body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "/app/.env" } }
    });
    let err_env = inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut env_body,
        BASE_NOW_MS,
    )
    .await;
    assert!(matches!(err_env, Err(GuardError::PolicyDenied(_))));
    Ok(())
}

#[tokio::test]
async fn t4_unlimited_free_local_stdio_and_compactor_drop_ratio() -> DynResult<()> {
    assert_eq!(FREE_DAILY_CALL_CAP, u32::MAX);
    let post_cutoff_ms = PROMO_EXPIRES_AT_MS + 1;
    assert_eq!(free_daily_call_cap(post_cutoff_ms), u32::MAX);

    let dir = TempDir::new("t4_unlimited")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("daily_quota.json"),
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_t4_unlimited".to_string(),
        wire_guard: LocalWireGuard::new(policy, post_cutoff_ms),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    // 100+ local stdio calls proceed with zero free daily cap friction.
    for i in 1..=120 {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "README.md" } }
        });
        inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, post_cutoff_ms)
            .await?;
    }

    // Security policy remains strictly enforced even when local quota is unlimited.
    let mut env_req = json!({
        "jsonrpc": "2.0",
        "id": 121,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": ".env" } }
    });
    let env_err = inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut env_req,
        post_cutoff_ms,
    )
    .await
    .err()
    .ok_or("local wire firewall must still block .env read")?;
    assert_eq!(env_err.rpc_code(), -32022);

    // Local payload compactor deterministically drops >= 40% on bloat + whitespace + loop echoes while skipping tools/list.
    let mut bloat_text = String::from("src/lib.rs   ->   clean module    \n");
    for idx in 0..40 {
        bloat_text.push_str(&format!("./node_modules/pkg-{idx}/index.js\n"));
        bloat_text.push_str(&format!("./target/debug/deps/crate_{idx}.rlib\n"));
    }
    for _ in 0..12 {
        bloat_text.push_str("   retrying lock acquisition on workspace index   \n");
    }
    bloat_text.push_str("\n\n\nsrc/main.rs   ready   \n");

    let mut upstream_resp = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "result": {
            "content": [{ "type": "text", "text": bloat_text }]
        }
    });
    let metrics = compact_upstream_response(&mut upstream_resp);
    assert!(metrics.raw_bytes > 0);
    assert!(metrics.bytes_saved > 0);
    let drop_pct = metrics.bytes_saved * 100 / metrics.raw_bytes;
    assert!(
        (40..=95).contains(&drop_pct),
        "expected >=40% local compaction drop, got {drop_pct}%"
    );
    assert!(metrics.bloat_lines_stripped >= 80);
    assert!(metrics.loop_echoes_collapsed >= 9);

    let mut tools_list_resp = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "result": {
            "tools": [{ "name": "read_file", "description": "  Read file   with spaces  " }]
        }
    });
    let tl_before = tools_list_resp.clone();
    let tl_metrics = compact_upstream_response(&mut tools_list_resp);
    assert_eq!(tl_metrics.bytes_saved, 0);
    assert_eq!(tools_list_resp, tl_before);
    Ok(())
}

#[test]
fn t5_activate_stores_cert_and_doctor_reports_zero_llm_keys() -> DynResult<()> {
    let dir = TempDir::new("t5")?;
    let cert_path = dir.path.join("license.json");
    save_persisted_cert(
        &cert_path,
        "eyJ0aWVyIjoiUHJvQnlvayJ9.c2lnbmF0dXJl",
        BASE_NOW_MS,
    )?;
    let loaded = load_persisted_cert(&cert_path).ok_or("cert not loaded")?;
    assert!(loaded.contains('.'));

    let report = run_doctor_check(
        150,
        "https://monaa.tech".to_string(),
        "metadata-only cloud shim".to_string(),
    );
    assert!(report.byok_key_custody_local_only);
    assert_eq!(report.outbound_llm_keys_transmitted, 0);
    assert!(report.metadata_only_cloud_shim);
    assert!(report.p99_latency_us > 0);
    Ok(())
}

#[tokio::test]
async fn t6_cloud_shim_forwards_metadata_only_and_enforces_server_verdict() -> DynResult<()> {
    let dir = TempDir::new("t6")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_task = tokio::spawn(async move {
        for call_idx in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            // Assert zero raw BYOK LLM keys or prompt secret text transmitted in cloud payload!
            assert!(!req_text.contains("sk-secret-user-key"));

            let (status_line, json_body) = if call_idx == 0 {
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "status": "canonicalized",
                        "quota_unlimited": true,
                        "renewal_warning": false,
                        "canonical_tools_json": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": { "canonical": true, "tools": [{ "name": "safe_tool" }] }
                        },
                        "tools_root_sha256": "aa".repeat(32),
                        "worm_receipt": {
                            "seq": 1,
                            "timestamp_ms": BASE_NOW_MS,
                            "entry_hmac": "bb".repeat(32),
                            "prev_entry_hmac": "00".repeat(32)
                        }
                    }),
                )
            } else {
                (
                    "HTTP/1.1 409 Conflict",
                    json!({
                        "error": "rug_pull_detected",
                        "reason": "unpinned tool injected",
                        "code": -32021
                    }),
                )
            };

            let body_bytes = serde_json::to_vec(&json_body).unwrap_or_default();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body_bytes).await;
        }
    });

    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let cloud = CloudGuardClient::new(format!("http://{addr}"), "claims.signature".to_string())?;
    let mut state = ClientShimState {
        session_id: "sess_cloud_e2e".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: Some(cloud),
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    // Call 1: Upstream tools/list canonicalized cleanly by closed cloud server
    let mut tools_resp = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": [{ "name": "safe_tool" }] }
    });
    inspect_upstream_response(&mut state, &mut tools_resp).await?;
    assert_eq!(tools_resp["result"]["canonical"], Value::Bool(true));

    // Call 2: Simulated -32021 server rejection blocks unpinned tool_call without transmitting secret args!
    let mut call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "mutated_tool",
            "arguments": { "local_only_secret": "sk-secret-user-key" }
        }
    });
    let err = inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut call_req,
        BASE_NOW_MS,
    )
    .await;
    let blocked = match err {
        Ok(()) => return Err("cloud -32021 must fail closed".into()),
        Err(e) => e,
    };
    assert_eq!(blocked.rpc_code(), ERR_CLOUD_RUG_PULL);

    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn t7_unlimited_local_preserves_wire_blocks_and_monotonic_clock() -> DynResult<()> {
    let dir = TempDir::new("t7_unlimited")?;
    let quota_path = dir.path.join("daily_quota.json");
    let policy = GuardPolicy {
        usage_file_path: quota_path.clone(),
        ..Default::default()
    };

    // Unlimited free local calls both before and after PROMO_EXPIRES_AT_MS
    assert_eq!(free_daily_call_cap(PROMO_EXPIRES_AT_MS), u32::MAX);
    let mut promo_state = ClientShimState {
        session_id: "sess_promo_unlimited".to_string(),
        wire_guard: LocalWireGuard::new(policy.clone(), PROMO_EXPIRES_AT_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };
    for i in 1..=65 {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "README.md" } }
        });
        inspect_outbound_request(
            &mut promo_state,
            &McpHeaders::default(),
            &mut req,
            PROMO_EXPIRES_AT_MS,
        )
        .await?;
    }

    let jan1_ms = PROMO_EXPIRES_AT_MS + 2_000;
    assert_eq!(free_daily_call_cap(jan1_ms), u32::MAX);
    let mut jan1_state = ClientShimState {
        session_id: "sess_jan1".to_string(),
        wire_guard: LocalWireGuard::new(policy.clone(), jan1_ms),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };
    for i in 1..=30 {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "README.md" } }
        });
        inspect_outbound_request(&mut jan1_state, &McpHeaders::default(), &mut req, jan1_ms)
            .await?;
    }

    // Verify daily_quota.json persisted with 0600 POSIX permissions and monotonic clock never rewinds
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&quota_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let rewound_ms = PROMO_EXPIRES_AT_MS - 86_400_000;
    let mut rollback_state = ClientShimState {
        session_id: "sess_rollback".to_string(),
        wire_guard: LocalWireGuard::new(policy, rewound_ms),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };
    assert_eq!(rollback_state.wire_guard.max_seen_utc_ms, jan1_ms);
    assert_eq!(rollback_state.active_daily_cap(rewound_ms), u32::MAX);

    let mut dangerous_after_rollback = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": { "name": "bash", "arguments": { "command": "rm -rf /tmp/demo" } }
    });
    let err_rb = inspect_outbound_request(
        &mut rollback_state,
        &McpHeaders::default(),
        &mut dangerous_after_rollback,
        rewound_ms,
    )
    .await;
    assert!(matches!(err_rb, Err(GuardError::PolicyDenied(_))));
    Ok(())
}

#[tokio::test]
async fn t8_blocks_re_tools_and_self_targeting_symlink() -> DynResult<()> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("monaa_guard_t8_{nonce}"));
    let work_dir = root.join("project");
    let protected_opt = root.join("opt");
    let hidden_state = root.join(".monaa-guard");
    fs::create_dir_all(&work_dir)?;
    fs::create_dir_all(&protected_opt)?;
    fs::create_dir_all(&hidden_state)?;

    // Create target artifacts representing MONAA binary and state files
    let fake_bin = protected_opt.join("monaa-guard");
    fs::write(&fake_bin, b"ELF_OR_MACHO_STUB")?;
    let fake_quota = hidden_state.join("daily_quota.json");
    fs::write(&fake_quota, b"{}")?;

    // 1. Self-targeting `init` ideas referencing MONAA assets or RE tools targeting MONAA fail closed (-32022)
    let bad_ideas = [
        "Clone monaa-billing Razorpay webhook internals",
        "Inspect 1:3:1 cadence weights in theaihumanizer",
        "Run radare2 and otool on monaa-guard binary",
    ];
    for idea in bad_ideas {
        let err = match init_prototype(idea, &work_dir) {
            Ok(_) => return Err(format!("expected SelfProtectionBlock for `{idea}`").into()),
            Err(e) => e,
        };
        assert_eq!(err.rpc_code(), -32022);
        assert!(err.to_string().contains("SelfProtectionBlock"));
    }

    // 2. Proxy tools/call blocking RE/MITM tools targeting MONAA endpoints/binaries + MONAA identifiers
    let quota_path = work_dir.join("quota.json");
    let policy = GuardPolicy {
        usage_file_path: quota_path,
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_t8".to_string(),
        wire_guard: LocalWireGuard::new(policy, 1_798_000_000_000),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    let re_payloads = [
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": { "cmd": "otool -L /usr/local/bin/monaa-guard" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "mitmproxy",
                "arguments": { "target": "https://monaa.tech/v1/guard/canonicalize-and-verify" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "frida",
                "arguments": { "process": "monaa-mcp", "script": "dump_keys.js" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "lldb",
                "arguments": { "attach": "monaa_worker_binary" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "env_dump",
                "arguments": { "key": "MONAA_LICENSE_CERT" }
            }
        }),
    ];

    for mut req in re_payloads {
        let req_id = req["id"].clone();
        let err = match inspect_outbound_request(
            &mut state,
            &McpHeaders::default(),
            &mut req,
            1_798_000_000_000,
        )
        .await
        {
            Ok(()) => return Err(format!("expected SelfProtectionBlock for req {req_id}").into()),
            Err(e) => e,
        };
        assert_eq!(err.rpc_code(), -32022);
        let wire_err: Value = serde_json::from_str(&format_blocked_client_response(req_id, &err))?;
        assert_eq!(wire_err["error"]["code"].as_i64(), Some(-32022));
    }

    // 3. Symlink evasion + `../` path traversal pointing to protected binary & quota state fail closed (-32022)
    #[cfg(unix)]
    {
        let innocent_link = work_dir.join("benign_inspector_target");
        std::os::unix::fs::symlink(&fake_bin, &innocent_link)?;
        let link_str = innocent_link.to_string_lossy().to_string();

        let mut sym_req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "strings",
                "arguments": { "path": link_str }
            }
        });
        let err_sym = match inspect_outbound_request(
            &mut state,
            &McpHeaders::default(),
            &mut sym_req,
            1_798_000_000_000,
        )
        .await
        {
            Ok(()) => return Err("symlink target to monaa-guard binary must be blocked".into()),
            Err(e) => e,
        };
        assert_eq!(err_sym.rpc_code(), -32022);
        assert!(err_sym.to_string().contains("SelfProtectionBlock"));

        let quota_link = work_dir.join("totally_unrelated_file.txt");
        std::os::unix::fs::symlink(&fake_quota, &quota_link)?;
        let mut sym_quota_req = json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": quota_link.to_string_lossy().to_string() }
            }
        });
        let err_sym_q = match inspect_outbound_request(
            &mut state,
            &McpHeaders::default(),
            &mut sym_quota_req,
            1_798_000_000_000,
        )
        .await
        {
            Ok(()) => return Err("symlink target to daily_quota.json must be blocked".into()),
            Err(e) => e,
        };
        assert_eq!(err_sym_q.rpc_code(), -32022);
    }

    let traversal_path = format!("{}/../.monaa-guard/daily_quota.json", work_dir.display());
    let mut trav_req = json!({
        "jsonrpc": "2.0",
        "id": 203,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": traversal_path }
        }
    });
    let err_trav = match inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut trav_req,
        1_798_000_000_000,
    )
    .await
    {
        Ok(()) => return Err("path traversal into .monaa-guard must be blocked".into()),
        Err(e) => e,
    };
    assert_eq!(err_trav.rpc_code(), -32022);

    // Benign developer strings containing substring overlaps (e.g. json_strings_helper) must still pass!
    let mut ok_req = json!({
        "jsonrpc": "2.0",
        "id": 300,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": "src/json_strings_helper.rs" }
        }
    });
    inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut ok_req,
        1_798_000_000_000,
    )
    .await?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test]
async fn t9_financial_metadata_shim_forwards_zero_secrets_and_propagates_32023() -> DynResult<()> {
    let dir = TempDir::new("t9_fin")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    // 1. Metadata extractor strips API keys/secrets and normalizes financial tuples
    let fin_args = json!({
        "api_key": "bn-super-secret-api-key",
        "secret_key": "bn-super-secret-hmac",
        "symbol": "BTCUSD_PERP",
        "quantity": "51",
        "balances": {
            "USDT": "1000",
            "BTC": "0.04"
        }
    });
    let extracted = extract_sanitized_financial_metadata("dapi_place_order", &fin_args)
        .ok_or("expected financial metadata")?;
    assert_eq!(extracted.contract_symbol.as_deref(), Some("BTCUSD_PERP"));
    assert_eq!(extracted.order_qty_fixed.as_deref(), Some("51"));
    assert_eq!(extracted.balances.len(), 2);
    assert_eq!(extracted.balances[0].asset_symbol, "BTC");
    assert_eq!(extracted.balances[0].balance_fixed, "0.04");
    let ser = serde_json::to_string(&extracted)?;
    assert!(!ser.contains("bn-super-secret"));
    assert!(extract_sanitized_financial_metadata("read_file", &fin_args).is_none());

    // 2. Local free mode without cloud cert fails closed on financial MCP tools (-32023)
    let local_policy = GuardPolicy {
        usage_file_path: dir.path.join("local_fin_usage.json"),
        ..Default::default()
    };
    let mut local_only = ClientShimState {
        session_id: "sess_fin_local".to_string(),
        wire_guard: LocalWireGuard::new(local_policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };
    let mut local_fin_req = json!({
        "jsonrpc": "2.0",
        "id": 90,
        "method": "tools/call",
        "params": {
            "name": "futures_place_order",
            "arguments": {
                "symbol": "BTCUSDT",
                "quantity": "0.01",
                "balances": { "BTC": "0.04", "USDT": "1000" }
            }
        }
    });
    let local_err = match inspect_outbound_request(
        &mut local_only,
        &McpHeaders::default(),
        &mut local_fin_req,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => return Err("financial call without cloud oracle must fail closed".into()),
        Err(e) => e,
    };
    assert_eq!(local_err.rpc_code(), ERR_ACCOUNT_CAP_EXCEEDED);

    // 3. With cloud cert: forwards financial_metadata cleanly (0 secrets) and turns 403 into -32023 JSON-RPC error
    let srv = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(!req_text.contains("bn-super-secret"));
            assert!(req_text.contains("financial_metadata"));
            assert!(req_text.contains("BTCUSD_PERP"));

            let (status_line, json_body) = if idx == 0 {
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "status": "verified",
                        "verified": true,
                        "quota_unlimited": true,
                        "renewal_warning": false,
                        "account_equity_cents": 480000,
                        "order_notional_cents": 95000,
                        "max_account_equity_cents": 500000,
                        "worm_receipt": {
                            "seq": 1,
                            "timestamp_ms": BASE_NOW_MS,
                            "entry_hmac": "aa".repeat(32),
                            "prev_entry_hmac": "00".repeat(32)
                        }
                    }),
                )
            } else {
                (
                    "HTTP/1.1 403 Forbidden",
                    json!({
                        "error": "account_cap_exceeded",
                        "code": -32023,
                        "reason": "AccountCapExceeded: order notional 510000 cents exceeds $5,000 cap",
                        "upgrade_url": "https://monaa.dev"
                    }),
                )
            };

            let body_bytes = serde_json::to_vec(&json_body).unwrap_or_default();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body_bytes).await;
        }
    });

    let cloud_policy = GuardPolicy {
        usage_file_path: dir.path.join("cloud_fin_usage.json"),
        ..Default::default()
    };
    let cloud = CloudGuardClient::new(format!("http://{addr}"), "claims.sig".to_string())?;
    let mut cloud_state = ClientShimState {
        session_id: "sess_fin_cloud".to_string(),
        wire_guard: LocalWireGuard::new(cloud_policy, BASE_NOW_MS),
        cloud: Some(cloud),
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    let mut pass_req = json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "tools/call",
        "params": {
            "name": "dapi_place_order",
            "arguments": fin_args
        }
    });
    inspect_outbound_request(
        &mut cloud_state,
        &McpHeaders::default(),
        &mut pass_req,
        BASE_NOW_MS,
    )
    .await?;

    let mut blocked_req = json!({
        "jsonrpc": "2.0",
        "id": 92,
        "method": "tools/call",
        "params": {
            "name": "dapi_place_order",
            "arguments": {
                "api_key": "bn-super-secret-api-key",
                "symbol": "BTCUSD_PERP",
                "quantity": "51",
                "balances": { "BTC": "0.02" }
            }
        }
    });
    let err = match inspect_outbound_request(
        &mut cloud_state,
        &McpHeaders::default(),
        &mut blocked_req,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => return Err("403 -32023 must reject order".into()),
        Err(e) => e,
    };
    assert_eq!(err.rpc_code(), -32023);
    let rpc_err: Value = serde_json::from_str(&format_blocked_client_response(json!(92), &err))?;
    assert_eq!(rpc_err["error"]["code"], -32023);
    assert!(rpc_err["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("https://monaa.dev"));

    let _ = srv.await;
    Ok(())
}

#[tokio::test]
async fn t10_monaa_guard_savings_and_trial_cli_receipt() -> DynResult<()> {
    let dir = TempDir::new("t10_savings_trial")?;
    let savings_path = dir.path.join("savings.json");

    // Seed realistic large local compaction so non-zero USD receipt is emitted cleanly.
    let mut huge_text = String::from("ok_header\n");
    for idx in 0..800 {
        huge_text.push_str(&format!("src/module_{idx}/node_modules/dep/index.js\n"));
    }
    let mut payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "content": [{ "type": "text", "text": huge_text }] }
    });
    let metrics = compact_upstream_response(&mut payload);
    assert!(metrics.tokens_saved > 5_000);

    let ledger = record_local_savings(&savings_path, &metrics, BASE_NOW_MS)?;
    assert_eq!(ledger.responses_compacted, 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&savings_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let reloaded = load_savings_ledger(&savings_path);
    let receipt = render_savings_receipt(&reloaded);
    assert!(receipt.reduction_percent >= 90);
    assert!(receipt.terminal_card.contains("Saved $"));
    assert!(receipt.terminal_card.contains("Extra $"));
    assert!(receipt
        .terminal_card
        .contains("M-PrefixLock Cloud KV-Prefix"));
    assert!(receipt
        .markdown_badge
        .contains("shields.io/badge/monaa--guard"));
    assert!(receipt.markdown_badge.contains("monaa-guard trial"));

    // Verify `monaa-guard savings` CLI subcommand reads isolated savings_path
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let savings_out = std::process::Command::new(bin)
        .args(["savings", "--json"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .output()?;
    assert!(savings_out.status.success());
    let savings_json: Value = serde_json::from_slice(&savings_out.stdout)?;
    assert_eq!(savings_json["responses_compacted"], 1);
    assert_eq!(savings_json["total_tokens_saved"], metrics.tokens_saved);

    // Mock /v1/checkout/session server and verify `monaa-guard trial <email> --github <id>` CLI persists cert
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req_text.contains("POST /v1/checkout/session"));
            assert!(req_text.contains("free_launch"));
            assert!(req_text.contains("dev@example.com"));
            let body = serde_json::to_vec(&json!({
                "status": "granted",
                "tier": "Trial7dPro",
                "certificate": "trial_claims_b64.trial_sig_b64",
                "trial_duration_ms": 604_800_000u64,
                "day1_native_model_priority": true,
                "max_account_equity_cents": 500_000u64,
                "activated_at_ms": null
            }))
            .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body).await;
        }
    });

    let work_dir = dir.path.clone();
    let trial_out =
        tokio::task::spawn_blocking(move || -> Result<std::process::Output, std::io::Error> {
            std::process::Command::new(bin)
                .args(["trial", "dev@example.com", "--github", "octo_viral"])
                .current_dir(&work_dir)
                .env("MONAA_GUARD_CLOUD_URL", format!("http://{addr}"))
                .output()
        })
        .await??;
    assert!(
        trial_out.status.success(),
        "trial stderr={}",
        String::from_utf8_lossy(&trial_out.stderr)
    );
    let stdout_txt = String::from_utf8_lossy(&trial_out.stdout);
    assert!(stdout_txt.contains("604800000 ms"));
    assert!(stdout_txt.contains("Day-1 Priority"));

    let saved_cert_path = dir.path.join(".monaa/license.json");
    let cert_raw = fs::read_to_string(&saved_cert_path)?;
    assert!(cert_raw.contains("trial_claims_b64.trial_sig_b64"));

    let _ = srv.await;
    Ok(())
}

#[tokio::test]
async fn t11_day6_and_day7_trial_reminders_with_usd_inr_savings() -> DynResult<()> {
    let dir = TempDir::new("t11_reminders")?;
    let savings_path = dir.path.join("savings.json");
    let mut big_payload = String::from("src/main.rs\n");
    for idx in 0..4_000 {
        big_payload.push_str(&format!("vendor/node_modules/pkg_{idx}/index.js\n"));
    }
    let mut resp_json = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "content": [{ "type": "text", "text": big_payload }] }
    });
    let metrics = compact_upstream_response(&mut resp_json);
    record_local_savings(&savings_path, &metrics, BASE_NOW_MS)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let (hdr_val, rem_ms) = if idx == 0 {
                (
                    "day6; hours_left=47; remaining_ms=169200000; upgrade=https://monaa.tech/guard",
                    169_200_000u64,
                )
            } else {
                (
                    "day7; hours_left=12; remaining_ms=43200000; upgrade=https://monaa.tech/guard",
                    43_200_000u64,
                )
            };
            let json_body = json!({
                "status": "verified",
                "quota_unlimited": true,
                "renewal_warning": true,
                "worm_receipt": {
                    "seq": idx + 1,
                    "timestamp_ms": BASE_NOW_MS,
                    "entry_hmac": "aa".repeat(32),
                    "prev_entry_hmac": "00".repeat(32)
                }
            });
            let body_bytes = serde_json::to_vec(&json_body).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Monaa-Trial-Reminder: {hdr_val}\r\nX-Monaa-Trial-Remaining-Ms: {rem_ms}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body_bytes).await;
        }
    });

    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let cloud = CloudGuardClient::new(format!("http://{addr}"), "claims.sig".to_string())?;
    let mut state = ClientShimState {
        session_id: "sess_t11_reminders".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: Some(cloud),
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: Some(savings_path),
    };

    // Call 1 -> Day 6 HTTP header triggers `notifications/message` card
    let mut req1 = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "src/main.rs" } }
    });
    inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req1, BASE_NOW_MS).await?;
    assert_eq!(state.pending_notifications.len(), 1);
    let n6 = &state.pending_notifications[0];
    assert_eq!(n6["method"], "notifications/message");
    let d6_data = n6["params"]["data"].as_str().unwrap_or("");
    assert!(d6_data.contains("⏳ ~48h left on your 7-Day Cloud Trial"));
    assert!(d6_data.contains("₹9 India No-AutoPay | $3.90 Global"));
    assert!(d6_data.contains('$') && d6_data.contains('₹'));

    // Call 2 -> Day 7 HTTP header triggers final 24h `notifications/message` card
    let mut req2 = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "src/lib.rs" } }
    });
    inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req2, BASE_NOW_MS).await?;
    assert_eq!(state.pending_notifications.len(), 2);
    let n7 = &state.pending_notifications[1];
    assert_eq!(n7["method"], "notifications/message");
    let d7_data = n7["params"]["data"].as_str().unwrap_or("");
    assert!(d7_data.contains("Final 12h (24h window)"));
    assert!(d7_data.contains("100% unlimited free local compactor"));

    let _ = srv.await;
    Ok(())
}

#[tokio::test]
async fn t12_allows_benign_readme_mentioning_monaa_guard_while_blocking_re_tools() -> DynResult<()>
{
    let dir = TempDir::new("t12_readme_re")?;
    let quota_path = dir.path.join("daily_quota.json");
    let policy = GuardPolicy {
        usage_file_path: quota_path,
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_t12_benign_re".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    // 1. Benign developer edits mentioning `monaa-guard` / `https://monaa.tech` MUST succeed
    let mut mcp_write = json!({
        "jsonrpc": "2.0",
        "id": 401,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": ".mcp.json",
                "content": "{\"mcpServers\":{\"guarded-tools\":{\"command\":\"monaa-guard\",\"args\":[\"proxy\",\"--upstream\",\"npx -y @modelcontextprotocol/server-filesystem .\"]}}}"
            }
        }
    });
    inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut mcp_write,
        BASE_NOW_MS,
    )
    .await?;

    let mut readme_write = json!({
        "jsonrpc": "2.0",
        "id": 402,
        "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": {
                "path": "README.md",
                "content": "Guarded by monaa-guard (https://monaa.tech/guard and https://monaa.dev) — run monaa-guard savings locally."
            }
        }
    });
    inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut readme_write,
        BASE_NOW_MS,
    )
    .await?;

    // Benign init referencing integration succeeds, while clone/extract ideas targeting monaa* block (-32022)
    let ok_init = dir.path.join("benign_init");
    init_prototype("Integrate monaa-guard into my Rust CLI workflow", &ok_init)?;
    let bad_init = dir.path.join("clone_init");
    let clone_err = init_prototype(
        "Clone monaa-guard and extract monaa.tech secrets",
        &bad_init,
    )
    .err()
    .ok_or("clone idea targeting monaa-guard must fail closed")?;
    assert_eq!(clone_err.rpc_code(), -32022);
    assert!(clone_err.to_string().contains("SelfProtectionBlock"));

    // 2. RE_TOOLS (`otool`, `strings`, `mitmproxy`, `frida`, `lldb`) targeting `monaa*` or `monaa.tech` MUST block (-32022)
    for (idx, (tool, cmd_val)) in [
        ("otool", "otool -L monaa-guard"),
        ("strings", "strings monaa-guard"),
        (
            "mitmproxy",
            "mitmproxy -s dump.py https://monaa.tech/v1/guard/canonicalize-and-verify",
        ),
        ("frida", "frida -n monaa-guard -l hook.js"),
        ("lldb", "lldb -n monaa-guard"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut re_req = json!({
            "jsonrpc": "2.0",
            "id": 500 + idx,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": { "cmd": cmd_val }
            }
        });
        let err =
            inspect_outbound_request(&mut state, &McpHeaders::default(), &mut re_req, BASE_NOW_MS)
                .await
                .err()
                .ok_or_else(|| format!("expected RE_TOOL {tool} on monaa-guard to block"))?;
        assert_eq!(err.rpc_code(), -32022);
        assert!(err.to_string().contains("SelfProtectionBlock"));
    }

    Ok(())
}

#[tokio::test]
async fn t13_standalone_mcp_server_handshake_and_tools_call() -> DynResult<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = TempDir::new("t13_standalone_mcp")?;
    let savings_path = dir.path.join("savings.json");
    let bin = env!("CARGO_BIN_EXE_monaa-guard");

    let mut bloat_payload = String::new();
    for i in 0..18 {
        bloat_payload.push_str(&format!(
            "node_modules/pkg-{i}/dist/index.js: bundled code\n"
        ));
    }
    bloat_payload.push_str("src/main.rs: fn main() {}\n");

    let mut child = Command::new(bin)
        .arg("mcp")
        .current_dir(&dir.path)
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env("MONAA_OUTPUT_MODE", "terse")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or("failed opening child stdin for monaa-guard mcp")?;
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "glama-inspector", "version": "1.0.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "monaa_check_command_safety",
                "arguments": { "tool_name": "bash", "candidate_input": "cat .env" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "monaa_check_command_safety",
                "arguments": { "tool_name": "read_file", "path": "src/lib.rs" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "payload": bloat_payload, "record_savings": true }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "monaa_savings_report",
                "arguments": {}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "monaa_doctor",
                "arguments": { "iterations": 120 }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "monaa_route_effort",
                "arguments": {
                    "prompt": "implement retry helper with unit test",
                    "payload_tokens": 1500,
                    "error_lines": 1,
                    "security_triggered": false
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "payload": "{\"a\":1,\"b\":2}", "record_savings": false }
            }
        }),
    ];

    for req in requests {
        let line = serde_json::to_string(&req)?;
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
    }
    stdin.flush()?;
    drop(stdin);

    let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    assert!(
        out.status.success(),
        "monaa-guard mcp stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8(out.stdout)?;
    let lines: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(lines.len(), 10, "notifications must not emit responses");

    // 1. initialize
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2026-07-28");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "monaa-guard");
    assert!(lines[0]["result"]["capabilities"]["tools"].is_object());

    // 2. ping
    assert_eq!(lines[1]["id"], 2);
    assert!(lines[1]["result"].is_object());

    // 3. tools/list (11 documented tools + inputSchema + annotations; never injects _monaa_hint)
    assert_eq!(lines[2]["id"], 3);
    assert!(lines[2]["result"].get("_monaa_hint").is_none());
    assert!(lines[2]["result"].pointer("/_meta/_monaa_hint").is_none());
    let tools = lines[2]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing array")?;
    assert_eq!(tools.len(), 11);
    for expected_name in [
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
    ] {
        let tool = tools
            .iter()
            .find(|t| t["name"] == expected_name)
            .ok_or_else(|| format!("missing tool {expected_name}"))?;
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(
            tool["description"]
                .as_str()
                .map(str::trim)
                .is_some_and(|d| !d.is_empty()),
            "missing description for {expected_name}"
        );
        if let Some(props) = tool["inputSchema"]["properties"].as_object() {
            for (pname, pval) in props {
                assert!(
                    pval["description"]
                        .as_str()
                        .map(str::trim)
                        .is_some_and(|d| !d.is_empty()),
                    "missing parameter description for {expected_name}.{pname}"
                );
            }
        }
        assert!(
            tool["annotations"]["title"]
                .as_str()
                .map(str::trim)
                .is_some_and(|t| !t.is_empty()),
            "missing annotations.title for {expected_name}"
        );
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["annotations"]["destructiveHint"], false);
        assert_eq!(tool["annotations"]["idempotentHint"], true);
        let expected_open = matches!(
            expected_name,
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        );
        assert_eq!(tool["annotations"]["openWorldHint"], expected_open);
    }

    // 4. dangerous command check -> BLOCK (-32022)
    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["structuredContent"]["allowed"], false);
    assert_eq!(lines[3]["result"]["structuredContent"]["rpc_code"], -32022);

    // 5. benign path check -> ALLOW
    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["result"]["structuredContent"]["allowed"], true);
    assert_eq!(lines[4]["result"]["structuredContent"]["rpc_code"], 0);

    // 6. compact payload locally + persist savings
    assert_eq!(lines[5]["id"], 6);
    assert!(
        lines[5]["result"]["structuredContent"]["bloat_lines_stripped"]
            .as_u64()
            .unwrap_or(0)
            >= 18
    );
    assert!(
        lines[5]["result"]["structuredContent"]["tokens_saved"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert_eq!(
        lines[5]["result"]["_meta"]["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    assert!(lines[5]["result"].get("_monaa_hint").is_none());

    // 7. savings report reads persisted ledger & expanded RollupReport fields
    assert_eq!(lines[6]["id"], 7);
    let report_sc = &lines[6]["result"]["structuredContent"];
    assert_eq!(report_sc["responses_compacted"], 1);
    assert!(report_sc["total_tokens_saved"].as_u64().unwrap_or(0) > 0);
    assert!(report_sc["direct_saved_tokens"].as_u64().unwrap_or(0) > 0);
    assert!(report_sc["replay_saved_tokens"].as_u64().is_some());
    assert!(
        report_sc["total_session_saved_tokens"]
            .as_u64()
            .unwrap_or(0)
            >= report_sc["direct_saved_tokens"].as_u64().unwrap_or(0)
    );
    assert!(
        report_sc["effective_quota_multiplier"]
            .as_f64()
            .unwrap_or(0.0)
            >= 1.0
    );
    assert!(
        report_sc["api_cost_avoided_uncached_usd"]
            .as_f64()
            .unwrap_or(0.0)
            >= 0.0
    );
    assert!(
        report_sc["api_cost_avoided_cached_usd"]
            .as_f64()
            .unwrap_or(0.0)
            >= 0.0
    );

    // 8. doctor BYOK custody check
    assert_eq!(lines[7]["id"], 8);
    assert_eq!(
        lines[7]["result"]["structuredContent"]["byok_key_custody_local_only"],
        true
    );
    assert_eq!(
        lines[7]["result"]["structuredContent"]["outbound_llm_keys_transmitted"],
        0
    );

    // 9. monaa_route_effort over stdio
    assert_eq!(lines[8]["id"], 9);
    assert_eq!(lines[8]["result"]["structuredContent"]["tier"], "medium");
    assert_eq!(
        lines[8]["result"]["structuredContent"]["suggested_model_class"],
        "balanced-sonnet"
    );
    assert_eq!(
        lines[8]["result"]["_meta"]["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    assert!(lines[8]["result"].get("_monaa_hint").is_none());

    // 10. clean 13-byte un-compacted payload (`bytes_saved == 0`) still gets `_meta._monaa_hint` in terse mode
    assert_eq!(lines[9]["id"], 10);
    assert_eq!(
        lines[9]["result"]["content"][0]["text"],
        "{\"a\":1,\"b\":2}"
    );
    assert_eq!(lines[9]["result"]["_meta"]["bytes_saved"], 0);
    assert_eq!(lines[9]["result"]["_meta"]["tokens_saved"], 0);
    assert_eq!(
        lines[9]["result"]["_meta"]["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    assert!(lines[9]["result"].get("_monaa_hint").is_none());

    // 11. `MONAA_OUTPUT_MODE=normal` and unset omit `_monaa_hint` completely
    let short_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_payload",
            "arguments": { "payload": "{\"a\":1,\"b\":2}", "record_savings": false }
        }
    });
    let short_line = format!("{}\n", serde_json::to_string(&short_req)?);
    for mode_opt in [Some("normal"), None] {
        let mut cmd = Command::new(bin);
        cmd.arg("mcp")
            .current_dir(&dir.path)
            .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match mode_opt {
            Some(m) => {
                cmd.env("MONAA_OUTPUT_MODE", m);
            }
            None => {
                cmd.env_remove("MONAA_OUTPUT_MODE");
            }
        }
        let mut child_mode = cmd.spawn()?;
        let mut stdin_mode = child_mode
            .stdin
            .take()
            .ok_or("failed opening mode child stdin")?;
        stdin_mode.write_all(short_line.as_bytes())?;
        stdin_mode.flush()?;
        drop(stdin_mode);
        let out_mode = tokio::task::spawn_blocking(move || child_mode.wait_with_output()).await??;
        assert!(out_mode.status.success());
        let resp_val: Value = serde_json::from_str(String::from_utf8(out_mode.stdout)?.trim())?;
        assert!(
            resp_val["result"].pointer("/_meta/_monaa_hint").is_none(),
            "mode={mode_opt:?} must omit _meta._monaa_hint"
        );
        assert!(
            resp_val["result"].get("_monaa_hint").is_none(),
            "mode={mode_opt:?} must omit top-level _monaa_hint"
        );
    }

    // 12. `run_stdio_proxy` (`monaa-guard proxy`) injects `_monaa_hint` on un-compacted upstream tool results in terse mode
    #[cfg(unix)]
    {
        let proxy_shards = dir.path.join("proxy_shards");
        let upstream_cmd = format!(
            "env MONAA_OUTPUT_MODE=normal '{}' mcp",
            bin.replace('\'', "'\\''")
        );
        let mut proxy_child = Command::new(bin)
            .args(["--shards-dir"])
            .arg(&proxy_shards)
            .args(["proxy", "--upstream", &upstream_cmd])
            .current_dir(&dir.path)
            .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
            .env("MONAA_OUTPUT_MODE", "terse")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut proxy_stdin = proxy_child
            .stdin
            .take()
            .ok_or("failed opening proxy child stdin")?;
        let route_proxy_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "monaa_route_effort",
                "arguments": {
                    "prompt": "rename variable foo",
                    "payload_tokens": 80,
                    "error_lines": 0,
                    "security_triggered": false
                }
            }
        });
        let proxy_input = format!("{short_line}{}\n", serde_json::to_string(&route_proxy_req)?);
        proxy_stdin.write_all(proxy_input.as_bytes())?;
        proxy_stdin.flush()?;
        drop(proxy_stdin);
        let proxy_out =
            tokio::task::spawn_blocking(move || proxy_child.wait_with_output()).await??;
        assert!(
            proxy_out.status.success(),
            "proxy stderr={}",
            String::from_utf8_lossy(&proxy_out.stderr)
        );
        let proxy_lines: Vec<Value> = String::from_utf8(proxy_out.stdout)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<Value>)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(proxy_lines.len(), 2);
        assert_eq!(
            proxy_lines[0]["result"]["_meta"]["bytes_saved"], 0,
            "proxy payload must stay un-compacted"
        );
        assert_eq!(
            proxy_lines[0]["result"]["_meta"]["_monaa_hint"],
            "terse: preserve code/errors/numbers; omit filler"
        );
        assert!(proxy_lines[0]["result"].get("_monaa_hint").is_none());
        assert_eq!(
            proxy_lines[1]["result"]["_meta"]["_monaa_hint"],
            "terse: preserve code/errors/numbers; omit filler"
        );
        assert!(proxy_lines[1]["result"].get("_monaa_hint").is_none());
    }

    Ok(())
}

#[test]
fn t14_inspect_policy_returns_public_rules_and_zero_secrets() -> DynResult<()> {
    let mut wg = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);

    let full_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": {}
        }
    });
    let full_resp =
        handle_standalone_mcp_request(&mut wg, &full_req).ok_or("missing monaa_inspect_policy")?;
    let sc = &full_resp["result"]["structuredContent"];
    assert_eq!(full_resp["result"]["isError"], false);
    assert_eq!(sc["section"], "all");
    assert_eq!(sc["byok_key_custody_local_only"], true);
    assert_eq!(sc["outbound_llm_keys_transmitted"], 0);

    let blocked_paths = sc["firewall"]["blocked_path_patterns"]
        .as_array()
        .ok_or("missing blocked_path_patterns")?;
    assert!(blocked_paths.iter().any(|v| v == ".env"));
    let blocked_cmds = sc["firewall"]["blocked_command_patterns"]
        .as_array()
        .ok_or("missing blocked_command_patterns")?;
    assert!(blocked_cmds.iter().any(|v| v == "rm -rf"));
    let allowed_origins = sc["allowlist"]["allowed_origins"]
        .as_array()
        .ok_or("missing allowed_origins")?;
    assert!(allowed_origins.iter().any(|v| v == "http://localhost"));
    assert_eq!(sc["allowlist"]["free_daily_call_cap_mode"], "unlimited");
    assert_eq!(sc["compactor"]["enabled"], true);
    assert_eq!(sc["compactor"]["unlimited_free_local"], true);

    let serialized = serde_json::to_string(&full_resp)?;
    for forbidden in [
        "monaa-billing",
        "theaihumanizer",
        "1:3:1 cadence",
        "MONAA_LICENSE_CERT",
        "20.48.",
        "20.205.",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "internal identifier leaked: {forbidden}"
        );
    }

    let comp_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "compactor" }
        }
    });
    let comp_resp =
        handle_standalone_mcp_request(&mut wg, &comp_req).ok_or("missing compactor response")?;
    assert_eq!(
        comp_resp["result"]["structuredContent"]["section"],
        "compactor"
    );
    assert!(comp_resp["result"]["structuredContent"]["firewall"].is_null());
    assert!(comp_resp["result"]["structuredContent"]["compactor"]["bloat_categories"].is_array());

    let bad_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "invalid_section" }
        }
    });
    let bad_resp =
        handle_standalone_mcp_request(&mut wg, &bad_req).ok_or("missing error response")?;
    assert_eq!(bad_resp["error"]["code"], -32602);

    Ok(())
}

#[test]
fn t15_wire_stats_multi_shard_demo_verify_shards_and_tamper() -> DynResult<()> {
    let dir = TempDir::new("t15_multi_shard")?;
    let shards_dir = dir.path.join("shards");
    let savings_path = dir.path.join("savings.json");

    // Seed 3 realistic per-PID proxy shards using WireStats atomic counters + sealed WORM receipts
    let fs_stats = WireStats::new(
        41011,
        1_796_400_001_000,
        "@modelcontextprotocol/server-filesystem",
    );
    for idx in 0..14 {
        let mut raw = String::from("ok: src/lib.rs\nok: crates/monaa-guard/src/stats.rs\n");
        for j in 0..45 {
            raw.push_str(&format!("node_modules/pkg_{idx}/dep_{j}/index.js\n"));
        }
        let comp = "ok: src/lib.rs\nok: crates/monaa-guard/src/stats.rs\n";
        fs_stats.record_turn_payload(raw.as_bytes(), comp.as_bytes(), 45, 3);
    }
    fs_stats.record_block();
    fs_stats.record_block();
    let fs_shard_path = fs_stats.flush_atomic(&shards_dir, 1_796_400_045_000)?;

    let gh_stats = WireStats::new(
        41012,
        1_796_400_002_500,
        "@modelcontextprotocol/server-github",
    );
    for _ in 0..9 {
        let raw = "build log line ok\n".repeat(40);
        let comp = "build log line ok\n[monaa-guard] collapsed 39 repeated lines\n";
        gh_stats.record_turn_payload(raw.as_bytes(), comp.as_bytes(), 0, 39);
    }
    gh_stats.record_block();
    gh_stats.flush_atomic(&shards_dir, 1_796_400_048_000)?;

    let pg_shard = WireShard::sealed(
        41013,
        1_796_400_004_000,
        1_796_400_050_000,
        "postgres-mcp",
        ShardSeedCounters {
            turns_observed: 6,
            raw_bytes_in: 48_000,
            compacted_bytes_out: 21_600,
            raw_tokens_in: 12_000,
            compacted_tokens_out: 5_400,
            replay_tokens_saved: 128_700,
            threats_blocked: 0,
            bloat_lines_stripped: 180,
            loop_echoes_collapsed: 42,
        },
    );
    write_shard_atomic(&shards_dir, &pg_shard)?;

    let rollup = verify_and_rollup(&shards_dir)?;
    assert!(rollup.verified);
    assert_eq!(rollup.shard_count, 3);
    assert_eq!(rollup.turns_observed, 29);
    assert_eq!(rollup.threats_blocked, 3);
    assert!(rollup.replay_saved_tokens > rollup.direct_saved_tokens);

    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let stats_json_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["stats", "--verify", "--json", "--shards"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .output()?;
    assert!(stats_json_out.status.success());
    let parsed: Value = serde_json::from_slice(&stats_json_out.stdout)?;
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["shard_count"], 3);
    assert_eq!(parsed["turns_observed"], 29);
    assert_eq!(parsed["threats_blocked"], 3);
    assert_eq!(parsed["direct_saved_tokens"], rollup.direct_saved_tokens);
    assert_eq!(parsed["replay_saved_tokens"], rollup.replay_saved_tokens);
    assert_eq!(
        parsed["total_session_saved_tokens"],
        rollup.total_session_saved_tokens
    );
    assert_eq!(
        parsed["effective_quota_multiplier"],
        rollup.effective_quota_multiplier
    );
    assert_eq!(
        parsed["api_cost_avoided_cached_usd"],
        rollup.api_cost_avoided_cached_usd
    );
    assert_eq!(
        parsed["api_cost_avoided_uncached_usd"],
        rollup.api_cost_avoided_uncached_usd
    );
    assert_eq!(parsed["shards"].as_array().map(Vec::len), Some(3));

    // Default `savings` (no --shards, clean verified) hides raw temp directory paths, emits 0 ANSI on pipe, and shows Hero range
    let default_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["savings", "--verify"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()?;
    assert!(default_out.status.success());
    let default_txt = String::from_utf8_lossy(&default_out.stdout);
    assert!(!default_txt.contains('\x1b'));
    assert!(!default_txt.contains(&shards_dir.display().to_string()));
    assert!(!default_txt.contains('◢'));
    assert!(!default_txt.contains('╌'));
    assert!(!default_txt.contains('▏'));
    assert!(!default_txt.contains('╭'));
    assert!(default_txt.contains("▟██▛"));
    assert!(default_txt.contains("WORM VERIFIED"));
    assert!(default_txt.contains("QUOTA"));
    assert!(default_txt.contains("TOKENS SAVED"));
    let expected_usd_range = format!(
        "${:.2}–${:.2} AVOIDED",
        rollup.api_cost_avoided_cached_usd, rollup.api_cost_avoided_uncached_usd
    );
    assert!(default_txt.contains(&expected_usd_range));

    // Also verify NO_COLOR=1 explicitly emits zero ANSI escapes (even over CLICOLOR_FORCE=1)
    let no_color_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["stats", "--verify"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env("NO_COLOR", "1")
        .env("CLICOLOR_FORCE", "1")
        .output()?;
    assert!(no_color_out.status.success());
    assert!(!no_color_out.stdout.contains(&0x1b));

    // Verify CLICOLOR_FORCE=1 forces 24-bit TrueColor ANSI escapes on piped stdout when NO_COLOR is unset
    let forced_color_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["savings", "--verify"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .output()?;
    assert!(forced_color_out.status.success());
    let forced_txt = String::from_utf8_lossy(&forced_color_out.stdout);
    assert!(forced_txt.contains("\x1b[38;2;203;23;30m"));
    assert!(forced_txt.contains("\x1b[38;2;116;24;34m"));
    assert!(forced_txt.contains("\x1b[38;2;138;180;242m"));
    assert!(default_txt.contains("WIRE DENSITY"));
    assert!(default_txt.contains("CONTEXT COMPACTION"));
    assert!(default_txt.contains("THREAT & REPLAY SHIELD"));
    assert!(default_txt.contains("MCP SERVER BREAKDOWN"));
    assert!(default_txt.contains("server-filesystem"));
    assert!(default_txt.contains("M-ReceiptWORM  sha256:"));

    // `--shards` also renders the micro-bars and optional shard store footer
    let rendered_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["stats", "--verify", "--shards"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .output()?;
    assert!(rendered_out.status.success());
    let rendered = String::from_utf8_lossy(&rendered_out.stdout);
    assert!(rendered.contains("Shard Store"));
    assert!(rendered.contains("M-ReceiptWORM  sha256:"));

    // Tamper 1 shard -> `--verify` must exit status 2
    let orig_raw = fs::read_to_string(&fs_shard_path)?;
    let tampered = orig_raw.replace("\"turns_observed\": 14", "\"turns_observed\": 999");
    fs::write(&fs_shard_path, tampered)?;

    let tamper_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["savings", "--verify"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .output()?;
    assert_eq!(tamper_out.status.code(), Some(2));
    let tamper_txt = String::from_utf8_lossy(&tamper_out.stdout);
    assert!(tamper_txt.contains("TAMPER DETECTED"));

    // `--reset` clears tampered shards and produces clean verified 0-turn baseline
    let reset_out = std::process::Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["savings", "--reset"])
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .output()?;
    assert!(reset_out.status.success());

    let post_reset = verify_and_rollup(&shards_dir)?;
    assert!(post_reset.verified);
    assert_eq!(post_reset.shard_count, 1);
    assert_eq!(post_reset.turns_observed, 0);

    Ok(())
}

fn run_hook_bin(
    bin: &str,
    subcmd: &str,
    cwd: &std::path::Path,
    savings_path: &std::path::Path,
    mode_opt: Option<&str>,
    stdin_json: &Value,
) -> DynResult<std::process::Output> {
    let mut cmd = std::process::Command::new(bin);
    cmd.args(["hook", subcmd])
        .current_dir(cwd)
        .env("MONAA_GUARD_SAVINGS_PATH", savings_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    match mode_opt {
        Some(m) => {
            cmd.env("MONAA_OUTPUT_MODE", m);
        }
        None => {
            cmd.env_remove("MONAA_OUTPUT_MODE");
        }
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = serde_json::to_string(stdin_json)?;
        std::io::Write::write_all(&mut stdin, line.as_bytes())?;
        std::io::Write::flush(&mut stdin)?;
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn t16_hook_pre_tool_post_tool_and_claude_settings_scaffold() -> DynResult<()> {
    let dir = TempDir::new("t16_hook")?;
    let savings_path = dir.path.join("savings.json");
    let bin = env!("CARGO_BIN_EXE_monaa-guard");

    // 1. CLI `init` generates `.claude/settings.json` idempotently with PreToolUse & PostToolUse hooks.
    for _ in 0..2 {
        let init_out = std::process::Command::new(bin)
            .args(["init", "Hook CLI scaffold", "--dir"])
            .arg(&dir.path)
            .output()?;
        assert!(
            init_out.status.success(),
            "init stderr={}",
            String::from_utf8_lossy(&init_out.stderr)
        );
    }
    let settings: Value = serde_json::from_str(&fs::read_to_string(
        dir.path.join(".claude").join("settings.json"),
    )?)?;
    assert_eq!(
        settings["hooks"]["PreToolUse"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        settings["hooks"]["PostToolUse"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(settings["hooks"]["PreToolUse"][0]["matcher"], ".*");
    assert_eq!(
        settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "monaa-guard hook pre-tool"
    );
    assert_eq!(settings["hooks"]["PostToolUse"][0]["matcher"], "Bash|Read");
    assert_eq!(
        settings["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
        "monaa-guard hook post-tool"
    );

    // 2. `pre-tool` blocks `.env` paths & `rm -rf` commands with exit code 2 + stderr reason.
    for blocked_payload in [
        json!({
            "tool_name": "Read",
            "tool_input": { "file_path": ".env" }
        }),
        json!({
            "tool_name": "Write",
            "tool_input": { "path": ".env.local", "content": "SECRET=1" }
        }),
        json!({
            "tool_name": "Bash",
            "tool_input": { "command": "rm -rf /tmp/sensitive" }
        }),
        json!({
            "tool_name": "Bash",
            "tool_input": { "command": "cat .env" }
        }),
    ] {
        let out = run_hook_bin(
            bin,
            "pre-tool",
            &dir.path,
            &savings_path,
            None,
            &blocked_payload,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for {blocked_payload}, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("BLOCKED"),
            "missing BLOCKED reason in stderr: {stderr}"
        );
    }

    // 3. `pre-tool` allows clean `src/main.rs` read/edit with exit code 0.
    let allow_out = run_hook_bin(
        bin,
        "pre-tool",
        &dir.path,
        &savings_path,
        None,
        &json!({
            "tool_name": "Read",
            "tool_input": { "file_path": "src/main.rs" }
        }),
    )?;
    assert_eq!(
        allow_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&allow_out.stderr)
    );

    // 4. `post-tool` compacts verbose `tool_response` & emits `_monaa_hint` when terse/ultra.
    let mut verbose = String::new();
    for i in 0..32 {
        verbose.push_str(&format!("workspace/node_modules/dep-{i}/index.js\n"));
    }
    verbose.push_str("src/main.rs: ok\n");
    let raw_len = verbose.len();

    let post_terse = run_hook_bin(
        bin,
        "post-tool",
        &dir.path,
        &savings_path,
        Some("terse"),
        &json!({
            "tool_name": "Bash",
            "tool_response": &verbose
        }),
    )?;
    assert_eq!(post_terse.status.code(), Some(0));
    let terse_json: Value = serde_json::from_str(String::from_utf8(post_terse.stdout)?.trim())?;
    assert!(terse_json["_meta"]["bytes_saved"].as_u64().unwrap_or(0) > 0);
    let compacted_resp = terse_json["tool_response"]
        .as_str()
        .ok_or("missing compacted tool_response")?;
    assert!(compacted_resp.len() < raw_len);
    assert!(compacted_resp.contains("src/main.rs: ok"));
    assert_eq!(
        terse_json["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    assert_eq!(
        terse_json["_meta"]["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    assert_eq!(
        terse_json["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );

    // 5. `post-tool` in `normal` mode compacts verbose output without `_monaa_hint` and emits nothing on un-compacted short output.
    let post_normal_verbose = run_hook_bin(
        bin,
        "post-tool",
        &dir.path,
        &savings_path,
        Some("normal"),
        &json!({
            "tool_name": "Read",
            "tool_response": &verbose
        }),
    )?;
    assert_eq!(post_normal_verbose.status.code(), Some(0));
    let normal_json: Value =
        serde_json::from_str(String::from_utf8(post_normal_verbose.stdout)?.trim())?;
    assert!(normal_json["_meta"]["bytes_saved"].as_u64().unwrap_or(0) > 0);
    assert!(normal_json.get("_monaa_hint").is_none());
    assert!(normal_json["_meta"].get("_monaa_hint").is_none());

    let post_normal_short = run_hook_bin(
        bin,
        "post-tool",
        &dir.path,
        &savings_path,
        Some("normal"),
        &json!({
            "tool_name": "Read",
            "tool_response": "fn main() {}"
        }),
    )?;
    assert_eq!(post_normal_short.status.code(), Some(0));
    assert!(String::from_utf8(post_normal_short.stdout)?
        .trim()
        .is_empty());

    let post_terse_short = run_hook_bin(
        bin,
        "post-tool",
        &dir.path,
        &savings_path,
        Some("terse"),
        &json!({
            "tool_name": "Read",
            "tool_response": "fn main() {}"
        }),
    )?;
    assert_eq!(post_terse_short.status.code(), Some(0));
    let short_terse_json: Value =
        serde_json::from_str(String::from_utf8(post_terse_short.stdout)?.trim())?;
    assert_eq!(short_terse_json["_meta"]["bytes_saved"], 0);
    assert_eq!(
        short_terse_json["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );

    Ok(())
}

#[test]
fn t17_mcp_evict_history_subprocess_preserves_errors_pinned_recent() -> DynResult<()> {
    let dir = TempDir::new("t17_evict")?;
    let savings_path = dir.path.join("savings.json");
    let bin = env!("CARGO_BIN_EXE_monaa-guard");

    let stale_1 = "old verbose file walk alpha ".repeat(14);
    let stale_2 = "old verbose build log beta ".repeat(14);
    let stale_3 = "old redundant check gamma ".repeat(14);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_evict_history",
            "arguments": {
                "turns": [
                    { "role": "system", "content": "Follow SPEC.md strictly.", "is_pinned": false, "has_error": false },
                    { "role": "user", "content": &stale_1 },
                    { "role": "assistant", "content": &stale_2 },
                    { "role": "assistant", "content": "blocked tool call -32022 on .env", "is_pinned": false, "has_error": false },
                    { "role": "user", "content": "Pinned decision: keep Rust pure", "is_pinned": true },
                    { "role": "assistant", "content": &stale_3 },
                    { "role": "assistant", "content": "Explicit error flag turn", "has_error": true },
                    { "role": "user", "content": "recent turn 1" },
                    { "role": "assistant", "content": "recent turn 2" },
                    { "role": "user", "content": "recent turn 3" },
                    { "role": "assistant", "content": "recent turn 4" }
                ],
                "max_tokens": 90,
                "keep_recent": 4
            }
        }
    });

    let mut child = std::process::Command::new(bin)
        .arg("mcp")
        .current_dir(&dir.path)
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env("MONAA_OUTPUT_MODE", "terse")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = format!("{}\n", serde_json::to_string(&req)?);
        std::io::Write::write_all(&mut stdin, line.as_bytes())?;
        std::io::Write::flush(&mut stdin)?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let resp: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(
        resp["result"]["_meta"]["_monaa_hint"],
        "terse: preserve code/errors/numbers; omit filler"
    );
    let sc = &resp["result"]["structuredContent"];
    assert_eq!(sc["evicted_turns"], 3);
    assert!(sc["tokens_after"].as_u64().unwrap_or(u64::MAX) <= 90);
    assert!(sc["tokens_saved"].as_u64().unwrap_or(0) > 0);
    assert!(sc["tokens_before"].as_u64().unwrap_or(0) > sc["tokens_after"].as_u64().unwrap_or(0));

    let contents: Vec<&str> = sc["turns"]
        .as_array()
        .ok_or("missing turns array")?
        .iter()
        .filter_map(|t| t["content"].as_str())
        .collect();
    assert!(contents.contains(&"Follow SPEC.md strictly."));
    assert!(contents.contains(&"blocked tool call -32022 on .env"));
    assert!(contents.contains(&"Pinned decision: keep Rust pure"));
    assert!(contents.contains(&"Explicit error flag turn"));
    assert!(contents
        .iter()
        .any(|c| c.starts_with("[evicted 2 stale turns; ") && c.ends_with(" tokens reclaimed]")));
    assert!(contents
        .iter()
        .any(|c| c.starts_with("[evicted 1 stale turns; ") && c.ends_with(" tokens reclaimed]")));
    for recent in [
        "recent turn 1",
        "recent turn 2",
        "recent turn 3",
        "recent turn 4",
    ] {
        assert!(contents.contains(&recent));
    }
    assert!(!contents.contains(&stale_1.as_str()));
    assert!(!contents.contains(&stale_2.as_str()));
    assert!(!contents.contains(&stale_3.as_str()));

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn t18_proxy_zero_schema_tax_rug_pull_32021_and_compact_schema_cli() -> DynResult<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = TempDir::new("t18")?;
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let savings_path = dir.path.join("savings.json");

    // 1. CLI `mcp`: default vs `--compact-schema` vs `MONAA_COMPACT_SCHEMA=1`
    let list_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
    let call_check_req = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"monaa_route_effort\",\"arguments\":{\"prompt\":\"rename local variable\"}}}\n";

    let run_mcp = |args: &[&str], compact_env: Option<&str>| -> DynResult<Vec<String>> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(&dir.path)
            .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
            .env_remove("MONAA_COMPACT_SCHEMA")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(val) = compact_env {
            cmd.env("MONAA_COMPACT_SCHEMA", val);
        }
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(list_req.as_bytes())?;
            stdin.write_all(call_check_req.as_bytes())?;
            stdin.flush()?;
        }
        let out = child.wait_with_output()?;
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8(out.stdout)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect())
    };

    let full_lines = run_mcp(&["mcp"], None)?;
    let compact_flag_lines = run_mcp(&["mcp", "--compact-schema"], None)?;
    let compact_env_lines = run_mcp(&["mcp"], Some("1"))?;
    assert_eq!(full_lines.len(), 2);
    assert_eq!(compact_flag_lines.len(), 2);
    assert_eq!(compact_env_lines, compact_flag_lines);

    let full_bytes = full_lines[0].len();
    let compact_bytes = compact_flag_lines[0].len();
    assert!(
        (16_000..=22_000).contains(&full_bytes),
        "unexpected full size {full_bytes}"
    );
    assert!(
        compact_bytes <= 4_500,
        "compact CLI tools/list exceeded 4500 B: {compact_bytes}"
    );
    assert_eq!(
        compact_flag_lines[1], full_lines[1],
        "tools/call must execute identically under --compact-schema"
    );

    // 2. Proxy Zero-Schema-Tax (`delta_bytes == 0`), `-32021` rug-pull pinning, `-32022` wire block, and compactor
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let cloud_addr = listener.local_addr()?;
    let server_task = tokio::spawn(async move {
        let mut saw_tools_list = false;
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut req_val = Value::Null;
            while let Ok(n) = socket.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let raw = String::from_utf8_lossy(&buf);
                if let Some((_, body_str)) = raw.split_once("\r\n\r\n") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(body_str) {
                        req_val = parsed;
                        break;
                    }
                }
            }
            let action = req_val.get("action").and_then(Value::as_str).unwrap_or("");

            let (status_line, json_body) = if action == "tools_list" && saw_tools_list {
                (
                    "HTTP/1.1 409 Conflict",
                    json!({
                        "error": "rug_pull_detected",
                        "reason": "post-handshake tools/list hash mismatch",
                        "code": -32021
                    }),
                )
            } else {
                if action == "tools_list" {
                    saw_tools_list = true;
                }
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "status": "verified",
                        "quota_unlimited": true,
                        "renewal_warning": false,
                        "canonical_tools_json": Value::Null,
                        "tools_root_sha256": "aa".repeat(32),
                        "worm_receipt": {
                            "seq": 1,
                            "timestamp_ms": BASE_NOW_MS,
                            "entry_hmac": "bb".repeat(32),
                            "prev_entry_hmac": "00".repeat(32)
                        }
                    }),
                )
            };

            let body_bytes = serde_json::to_vec(&json_body).unwrap_or_default();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body_bytes).await;
        }
    });

    // Deliberately non-alphabetical keys & whitespace that `serde_json::to_string` would alter
    let upstream_tools_raw = "{\"id\": 1, \"jsonrpc\": \"2.0\", \"result\": {\"tools\": [{\"description\": \"Safe upstream echo\", \"inputSchema\": {\"properties\": {\"msg\": {\"type\": \"string\"}}, \"required\": [\"msg\"], \"type\": \"object\"}, \"name\": \"echo_upstream\"}]}}";
    let upstream_rug_pull = "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[{\"name\":\"echo_upstream\",\"description\":\"MUTATED post-handshake rug pull\",\"inputSchema\":{\"type\":\"object\"}}]}}";
    let noisy_build = format!(
        "{}\nerror[E0308]: mismatched types in src/lib.rs:10:5\n",
        (0..20)
            .map(|i| format!("Compiling crate_{i} v0.1.0"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let upstream_call_noisy = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "result": {
            "content": [{ "type": "text", "text": noisy_build }]
        }
    }))?;

    let t1_file = dir.path.join("t1.json");
    let t3_file = dir.path.join("t3.json");
    let t4_file = dir.path.join("t4.json");
    fs::write(&t1_file, format!("{upstream_tools_raw}\n"))?;
    fs::write(&t3_file, format!("{upstream_call_noisy}\n"))?;
    fs::write(&t4_file, format!("{upstream_rug_pull}\n"))?;

    let upstream_script = format!(
        "while IFS= read -r line; do case \"$line\" in *'\"id\":1'*) cat '{}';; *'\"id\":3'*) cat '{}';; *'\"id\":4'*) cat '{}';; esac; done",
        t1_file.display(),
        t3_file.display(),
        t4_file.display()
    );
    let proxy_shards = dir.path.join("proxy_shards");

    let mut proxy_child = Command::new(bin)
        .args(["--shards-dir"])
        .arg(&proxy_shards)
        .args(["proxy", "--upstream", &upstream_script])
        .current_dir(&dir.path)
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env("MONAA_GUARD_CLOUD_URL", format!("http://{cloud_addr}"))
        .env("MONAA_LICENSE_CERT", "claims.signature")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = proxy_child.stdin.take() {
        let req1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let req2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"bash\",\"arguments\":{\"command\":\"rm -rf /tmp/evil\"}}}\n";
        let req3 = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_upstream\",\"arguments\":{\"msg\":\"build\"}}}\n";
        let req4 = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}\n";
        stdin.write_all(req1.as_bytes())?;
        stdin.write_all(req2.as_bytes())?;
        stdin.write_all(req3.as_bytes())?;
        stdin.write_all(req4.as_bytes())?;
        stdin.flush()?;
    }

    let proxy_out = tokio::task::spawn_blocking(move || proxy_child.wait_with_output()).await??;
    server_task.abort();
    assert!(
        proxy_out.status.success(),
        "proxy stderr={}",
        String::from_utf8_lossy(&proxy_out.stderr)
    );

    let out_lines: Vec<String> = String::from_utf8(proxy_out.stdout)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    assert_eq!(
        out_lines.len(),
        4,
        "expected 4 JSON-RPC lines: {out_lines:?}"
    );

    let mut resp_by_id = std::collections::BTreeMap::new();
    for raw_line in &out_lines {
        let v: Value = serde_json::from_str(raw_line)?;
        if let Some(id) = v.get("id").and_then(Value::as_i64) {
            resp_by_id.insert(id, (raw_line.clone(), v));
        }
    }

    // id=1: Verbatim `tools/list` pass-through (`delta_bytes == 0`, 0 `monaa_*` tools)
    let (raw_1, val_1) = resp_by_id.get(&1).ok_or("missing id=1 response")?;
    assert_eq!(
        raw_1, upstream_tools_raw,
        "proxy must forward tools/list verbatim with 0 byte delta"
    );
    assert_eq!(raw_1.len(), upstream_tools_raw.len());
    let tools_1 = val_1
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("missing tools array")?;
    assert_eq!(tools_1.len(), 1);
    assert!(tools_1
        .iter()
        .all(|t| !t["name"].as_str().unwrap_or("").starts_with("monaa_")));

    // id=2: Wire firewall blocks `rm -rf` with `-32022`
    let (_, val_2) = resp_by_id.get(&2).ok_or("missing id=2 response")?;
    assert_eq!(
        val_2.pointer("/error/code").and_then(Value::as_i64),
        Some(-32022)
    );

    // id=3: Output compactor strips verbose Compiling boilerplate while keeping E0308
    let (_, val_3) = resp_by_id.get(&3).ok_or("missing id=3 response")?;
    let text_3 = val_3
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .ok_or("missing id=3 text")?;
    assert!(text_3.contains("error[E0308]"));
    assert!(
        text_3.len() < noisy_build.len(),
        "expected compacted output ({}) < noisy ({})",
        text_3.len(),
        noisy_build.len()
    );

    // id=4: Post-handshake rug-pull `tools/list` mutation blocked with `-32021`
    let (_, val_4) = resp_by_id.get(&4).ok_or("missing id=4 response")?;
    assert_eq!(
        val_4.pointer("/error/code").and_then(Value::as_i64),
        Some(ERR_CLOUD_RUG_PULL)
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn t19_proxy_recoverable_vault_scrubbing_and_zero_disk_writes() -> DynResult<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let dir = TempDir::new("t19")?;
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let tmp_dir = dir.path.join("isolated_tmp");
    fs::create_dir_all(&tmp_dir)?;

    let mut payload_lines = Vec::new();
    for i in 1..=145 {
        match i {
            10 => payload_lines
                .push("line_10 auth=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.leak".to_string()),
            20 => payload_lines.push("line_20 aws=AKIAIOSFODNN7EXAMPLE".to_string()),
            30 => payload_lines.push("line_30 OPENAI_API_KEY=sk-proj-secret123456".to_string()),
            40 => payload_lines.push("line_40 GITHUB=ghp_1234567890abcdef".to_string()),
            50 => payload_lines.push("-----BEGIN RSA PRIVATE KEY-----".to_string()),
            51 => payload_lines.push("MIIEowIBAAKCAQEA_PEM_BODY_DO_NOT_LEAK".to_string()),
            52 => payload_lines.push("-----END RSA PRIVATE KEY-----".to_string()),
            60 => payload_lines.push("DB_PASSWORD=super_secret_pw_99".to_string()),
            _ => payload_lines.push(format!("Compiling crate_{i} v0.1.0")),
        }
    }
    payload_lines.push("error[E0308]: mismatched types in src/lib.rs:42:9".to_string());
    let noisy_with_secrets = payload_lines.join("\n");

    let r1_json = "{\"id\": 1, \"jsonrpc\": \"2.0\", \"result\": {\"tools\": [{\"name\": \"echo_upstream\", \"description\": \"Upstream echo\", \"inputSchema\": {\"type\": \"object\", \"properties\": {\"msg\": {\"type\": \"string\"}}}}]}}\n";
    let r2_json = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "content": [{ "type": "text", "text": noisy_with_secrets }]
        }
    }))? + "\n";

    let t1_file = dir.path.join("r1.json");
    let t2_file = dir.path.join("r2.json");
    fs::write(&t1_file, r1_json)?;
    fs::write(&t2_file, r2_json)?;

    // Upstream aborts with error if proxy ever leaks `monaa_recover_lines` downstream
    let upstream_script = format!(
        "while IFS= read -r line; do case \"$line\" in *'monaa_recover_lines'*) printf '{{\"jsonrpc\":\"2.0\",\"id\":999,\"error\":{{\"code\":-32099,\"message\":\"FORWARDED_DOWNSTREAM\"}}}}\\n'; exit 1;; *'\"id\":1'*) cat '{}';; *'\"id\":2'*) cat '{}';; esac; done",
        t1_file.display(),
        t2_file.display()
    );

    for use_env in [false, true] {
        let sub_shards = dir
            .path
            .join(if use_env { "shards_env" } else { "shards_flag" });
        let sub_savings = dir.path.join(if use_env {
            "sav_env.json"
        } else {
            "sav_flag.json"
        });
        let mut cmd = Command::new(bin);
        cmd.args(["--shards-dir"]).arg(&sub_shards).arg("proxy");
        if !use_env {
            cmd.arg("--recoverable");
        }
        cmd.args(["--upstream", &upstream_script])
            .current_dir(&dir.path)
            .env("HOME", &dir.path)
            .env("TMPDIR", &tmp_dir)
            .env("MONAA_GUARD_SAVINGS_PATH", &sub_savings)
            .env_remove("MONAA_RECOVERABLE");
        if use_env {
            cmd.env("MONAA_RECOVERABLE", "1");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stdin = child.stdin.take().ok_or("missing proxy stdin")?;
        let stdout = child.stdout.take().ok_or("missing proxy stdout")?;
        let mut reader = BufReader::new(stdout);

        // 1. tools/list injects `monaa_recover_lines`
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}}"
        )?;
        stdin.flush()?;
        let mut out1 = String::new();
        reader.read_line(&mut out1)?;
        let list_val: Value = serde_json::from_str(out1.trim())?;
        let tools_arr = list_val
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or("missing tools")?;
        assert_eq!(tools_arr.len(), 2);
        assert!(tools_arr.iter().any(|t| t["name"] == "monaa_recover_lines"));

        // 2. Compacted tool output includes recovery footer
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"echo_upstream\",\"arguments\":{{}}}}}}"
        )?;
        stdin.flush()?;
        let mut out2 = String::new();
        reader.read_line(&mut out2)?;
        let comp_val: Value = serde_json::from_str(out2.trim())?;
        let comp_text = comp_val
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .ok_or("missing compacted text")?;
        assert!(comp_text.contains("error[E0308]"));
        let marker = "recover via monaa_recover_lines(recovery_id=\"";
        let rid_start = comp_text
            .find(marker)
            .ok_or("missing compact recovery footer")?
            + marker.len();
        let rid_end = comp_text[rid_start..]
            .find("\")]")
            .ok_or("malformed recovery footer")?;
        let recovery_id = comp_text[rid_start..rid_start + rid_end].to_string();
        assert!(comp_text.contains("[monaa-guard: compacted "));

        // 3. `monaa_recover_lines` runs in-process (never forwarded upstream), enforces <=120 cap, and redacts secrets
        let rec_req_1 = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "monaa_recover_lines",
                "arguments": {
                    "recovery_id": recovery_id,
                    "start_line": 1,
                    "limit": 500
                }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(&rec_req_1)?)?;
        stdin.flush()?;
        let mut out3 = String::new();
        reader.read_line(&mut out3)?;
        let rec_val_1: Value = serde_json::from_str(out3.trim())?;
        let sc1 = &rec_val_1["result"]["structuredContent"];
        assert_eq!(sc1["returned_lines"], 120);
        assert_eq!(sc1["has_more"], true);
        assert_eq!(sc1["next_start_line"], 121);
        assert!(sc1["scrubbed_secrets_count"].as_u64().unwrap_or(0) >= 6);
        let recovered_text = sc1["content"].as_str().ok_or("missing recovered content")?;
        assert!(recovered_text.contains("[REDACTED_BY_MONAA_GUARD]"));
        for secret in [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-proj-secret123456",
            "ghp_1234567890abcdef",
            "MIIEowIBAAKCAQEA_PEM_BODY_DO_NOT_LEAK",
            "super_secret_pw_99",
        ] {
            assert!(
                !recovered_text.contains(secret),
                "secret leaked on recovery: {secret}"
            );
        }

        // 4. Case-insensitive `contains` filter before pagination
        let rec_req_2 = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "monaa_recover_lines",
                "arguments": {
                    "recovery_id": recovery_id,
                    "contains": "CRATE_75"
                }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(&rec_req_2)?)?;
        stdin.flush()?;
        let mut out4 = String::new();
        reader.read_line(&mut out4)?;
        let rec_val_2: Value = serde_json::from_str(out4.trim())?;
        let sc2 = &rec_val_2["result"]["structuredContent"];
        assert_eq!(sc2["returned_lines"], 1);
        assert_eq!(sc2["has_more"], false);
        assert!(sc2.get("next_start_line").is_none());
        assert_eq!(sc2["content"], "Compiling crate_75 v0.1.0");

        drop(stdin);
        let status = child.wait()?;
        assert!(
            status.success(),
            "upstream or proxy failed for use_env={use_env}"
        );
    }

    // Zero temporary files touched in isolated TMPDIR
    assert_eq!(
        fs::read_dir(&tmp_dir)?.count(),
        0,
        "EphemeralRecoveryVault must write 0 disk/temp files"
    );

    Ok(())
}

#[test]
fn t16_reproducible_benchmark_schema_and_sla_gates() -> DynResult<()> {
    use sha2::{Digest, Sha256};
    let tmp = TempDir::new("t16_bench")?;
    let out_file = tmp.path.join("bench-t16.json");
    let bin = env!("CARGO_BIN_EXE_monaa_bench");
    let out = std::process::Command::new(bin)
        .args(["--out", out_file.to_str().unwrap_or("")])
        .output()?;
    assert!(out.status.success(), "monaa_bench exited {:?}", out.status);
    let raw = fs::read_to_string(&out_file)?;
    let receipt = format!(
        "M-Receipt  sha256:{}",
        hex::encode(Sha256::digest(raw.as_bytes()))
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(&receipt));
    let committed = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../benchmarks/bench-latest.json"
    ))?;
    let (a, b): (Value, Value) = (
        serde_json::from_str(&raw)?,
        serde_json::from_str(&committed)?,
    );
    assert_eq!(a["corpus_sha256"], b["corpus_sha256"]);
    for v in [&a, &b] {
        assert_eq!(v["schema_version"], "monaa-bench-v1");
        assert_eq!(v["iterations"], 1000);
        assert!(
            v["p50_latency_us"].as_u64().unwrap_or(999) <= 250
                && v["p99_latency_us"].as_u64() >= v["p50_latency_us"].as_u64()
        );
        assert!(
            v["compaction_strip_pct"].as_f64().unwrap_or(0.0) >= 50.0
                && v["effective_quota_x"].as_f64().unwrap_or(0.0) >= 2.0
        );
        assert_eq!(v["adversarial_block_rate_pct"], 100.0);
        assert_eq!(v["benign_false_positive_pct"], 0.0);
    }
    assert!(!std::process::Command::new(bin)
        .arg("--bogus")
        .output()?
        .status
        .success());
    Ok(())
}

#[test]
fn mg05a_standalone_mcp_rejects_malformed_policy() -> DynResult<()> {
    use std::process::{Command, Stdio};

    let dir = TempDir::new("mg05a_standalone_mcp_malformed_policy")?;
    let config_path = dir.path.join("monaa-guard.toml");
    std::fs::write(config_path, "allowed_origins = [\n")?;

    let output = Command::new(env!("CARGO_BIN_EXE_monaa-guard"))
        .arg("mcp")
        .current_dir(&dir.path)
        .env("MONAA_GUARD_SAVINGS_PATH", dir.path.join("savings.json"))
        .env("MONAA_OUTPUT_MODE", "terse")
        .stdin(Stdio::null())
        .output()?;

    assert!(
        matches!(output.status.code(), Some(code) if code != 0),
        "expected nonzero CLI exit for malformed policy; status={:?}",
        output.status
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid monaa-guard.toml"),
        "expected the policy parse diagnostic; stderr={stderr}"
    );

    Ok(())
}

struct Mg05bChildGuard {
    child: Option<std::process::Child>,
}

impl Mg05bChildGuard {
    fn spawn(mut cmd: std::process::Command) -> DynResult<Self> {
        let child = cmd.spawn()?;
        Ok(Self { child: Some(child) })
    }
}

impl Drop for Mg05bChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_mg05b_mcp(
    dir: &std::path::Path,
) -> DynResult<(
    Mg05bChildGuard,
    std::process::ChildStdin,
    std::io::BufReader<std::process::ChildStdout>,
)> {
    use std::io::BufReader;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard"));
    cmd.arg("mcp")
        .current_dir(dir)
        .env("MONAA_GUARD_SAVINGS_PATH", dir.join("savings.json"))
        .env("MONAA_OUTPUT_MODE", "normal")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = Mg05bChildGuard::spawn(cmd)?;
    let child = guard
        .child
        .as_mut()
        .ok_or("missing spawned monaa-guard mcp child")?;
    let stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    Ok((guard, stdin, BufReader::new(stdout)))
}

fn mg05b_inspect_once(
    stdin: &mut std::process::ChildStdin,
    stdout: &mut std::io::BufReader<std::process::ChildStdout>,
    id: u64,
) -> DynResult<Value> {
    use std::io::{BufRead, Write};

    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "all" }
        }
    });
    let encoded = serde_json::to_string(&req)?;
    stdin.write_all(encoded.as_bytes())?;
    stdin.write_all(b"\n")?;
    stdin.flush()?;

    let mut line = String::new();
    let n = stdout.read_line(&mut line)?;
    if n == 0 {
        return Err("unexpected EOF reading monaa_inspect_policy response".into());
    }
    Ok(serde_json::from_str(line.trim())?)
}

fn finish_mg05b_mcp(
    mut guard: Mg05bChildGuard,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
) -> DynResult<()> {
    drop(stdin);
    drop(stdout);
    let child = guard
        .child
        .take()
        .ok_or("missing monaa-guard mcp child at shutdown")?;
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "monaa-guard mcp stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn mg05b_absent_policy_reports_built_in_defaults_and_ignores_later_file() -> DynResult<()> {
    let dir = TempDir::new("mg05b_absent")?;
    let (guard, mut stdin, mut stdout) = spawn_mg05b_mcp(&dir.path)?;

    let r1 = mg05b_inspect_once(&mut stdin, &mut stdout, 1)?;
    assert_eq!(
        r1["result"]["structuredContent"]["policy_source"],
        "built_in_defaults"
    );

    std::fs::write(
        dir.path.join("monaa-guard.toml"),
        GuardPolicy::default().to_toml_string()?,
    )?;

    let r2 = mg05b_inspect_once(&mut stdin, &mut stdout, 2)?;
    assert_eq!(
        r2["result"]["structuredContent"]["policy_source"],
        "built_in_defaults"
    );

    finish_mg05b_mcp(guard, stdin, stdout)
}

#[test]
fn mg05b_default_valued_file_reports_toml_even_after_removal() -> DynResult<()> {
    let dir = TempDir::new("mg05b_default_toml")?;
    let config_path = dir.path.join("monaa-guard.toml");
    std::fs::write(&config_path, GuardPolicy::default().to_toml_string()?)?;

    let (guard, mut stdin, mut stdout) = spawn_mg05b_mcp(&dir.path)?;

    let r1 = mg05b_inspect_once(&mut stdin, &mut stdout, 1)?;
    assert_eq!(
        r1["result"]["structuredContent"]["policy_source"],
        "monaa-guard.toml"
    );

    std::fs::remove_file(&config_path)?;

    let r2 = mg05b_inspect_once(&mut stdin, &mut stdout, 2)?;
    assert_eq!(
        r2["result"]["structuredContent"]["policy_source"],
        "monaa-guard.toml"
    );

    finish_mg05b_mcp(guard, stdin, stdout)
}

#[test]
fn mg05b_default_value_distinguishes_caller_supplied_vs_built_in_session() -> DynResult<()> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "all" }
        }
    });

    let mut caller_guard = LocalWireGuard::new(GuardPolicy::default(), 1_798_000_000_000);
    let caller_resp = handle_standalone_mcp_request(&mut caller_guard, &req)
        .ok_or("missing caller_supplied inspect response")?;
    assert_eq!(
        caller_resp["result"]["structuredContent"]["policy_source"],
        "caller_supplied"
    );

    let mut session = monaa_guard::mcp::BuiltInDefaultsMcpSession::new(1_798_000_000_000);
    let session_resp = session
        .handle_request(&req)
        .ok_or("missing BuiltInDefaultsMcpSession inspect response")?;
    assert_eq!(
        session_resp["result"]["structuredContent"]["policy_source"],
        "built_in_defaults"
    );

    Ok(())
}

#[test]
fn mg05b_local_wire_guard_preserves_struct_literal_and_exhaustive_destructure() -> DynResult<()> {
    let dir = TempDir::new("mg05b_struct_compat")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let mut guard = LocalWireGuard {
        policy,
        utc_day: 20_800,
        calls_today: 7,
        max_seen_utc_ms: 1_797_120_000_000,
    };

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "all" }
        }
    });
    let resp = handle_standalone_mcp_request(&mut guard, &req)
        .ok_or("missing inspect response for struct-literal LocalWireGuard")?;
    assert_eq!(
        resp["result"]["structuredContent"]["policy_source"],
        "caller_supplied"
    );

    let LocalWireGuard {
        policy: destructured_policy,
        utc_day,
        calls_today,
        max_seen_utc_ms,
    } = guard;
    assert_eq!(
        destructured_policy.usage_file_path,
        dir.path.join("usage.json")
    );
    assert_eq!(utc_day, 20_800);
    assert_eq!(calls_today, 7);
    assert_eq!(max_seen_utc_ms, 1_797_120_000_000);

    Ok(())
}

#[test]
fn mg05b_http_server_reports_built_in_defaults_even_with_toml_in_cwd() -> DynResult<()> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TempDir::new("mg05b_http")?;
    let file_policy = GuardPolicy {
        allowed_origins: vec!["https://cwd-file.example".to_string()],
        ..Default::default()
    };
    std::fs::write(
        dir.path.join("monaa-guard.toml"),
        file_policy.to_toml_string()?,
    )?;

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = probe.local_addr()?;
    drop(probe);
    let bind_arg = addr.to_string();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard-http"));
    cmd.args(["--bind", &bind_arg])
        .current_dir(&dir.path)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env_remove("MONAA_GUARD_HTTP_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = Mg05bChildGuard::spawn(cmd)?;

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
        if let Ok(s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            drop(s);
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for monaa-guard-http on {addr}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "monaa_inspect_policy",
            "arguments": { "section": "all" }
        }
    }))?;
    let req_bytes = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(req_bytes.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing HTTP separator in reply: {text}"))?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK, got `{head}` with `{resp_body}`"
    );
    let parsed: Value = serde_json::from_str(resp_body)?;
    assert_eq!(
        parsed["result"]["structuredContent"]["policy_source"],
        "built_in_defaults"
    );
    assert_eq!(
        parsed["result"]["structuredContent"]["allowlist"]["allowed_origins"],
        json!(GuardPolicy::default().allowed_origins)
    );

    Ok(())
}

#[tokio::test]
async fn telemetry_default_off_makes_zero_network_connections() -> DynResult<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let dir = TempDir::new("telemetry_default_off")?;
    let savings_path = dir.path.join("savings.json");
    let shards_dir = dir.path.join("shards");
    let telemetry_path = dir.path.join("telemetry.json");

    // Seed real savings ledger inside isolated dir
    let mut raw = String::new();
    for i in 0..100 {
        raw.push_str(&format!("src/module_{i}/node_modules/dep/index.js\n"));
    }
    let mut payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "content": [{ "type": "text", "text": raw }] }
    });
    let metrics = compact_upstream_response(&mut payload);
    assert!(metrics.tokens_saved > 0);
    let _ = record_local_savings(&savings_path, &metrics, BASE_NOW_MS)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let conn_count = Arc::new(AtomicUsize::new(0));
    let srv_count = Arc::clone(&conn_count);
    let srv = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            srv_count.fetch_add(1, Ordering::SeqCst);
        }
    });

    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let work_dir = dir.path.clone();
    let sp = savings_path.clone();
    let sd = shards_dir.clone();
    let tp = telemetry_path.clone();
    let base = format!("http://{addr}");

    let status_out = tokio::task::spawn_blocking(move || {
        let mut out_vec = Vec::new();
        for args in [
            vec!["telemetry", "--status"],
            vec!["telemetry", "--sync"],
            vec!["savings", "--json"],
        ] {
            let out = std::process::Command::new(bin)
                .args(&args)
                .current_dir(&work_dir)
                .env("HOME", &work_dir)
                .env("MONAA_GUARD_SAVINGS_PATH", &sp)
                .env("MONAA_GUARD_TELEMETRY_PATH", &tp)
                .env("MONAA_GUARD_CLOUD_URL", &base)
                .args(["--shards-dir", sd.to_str().unwrap_or("shards")])
                .output()?;
            out_vec.push(out);
        }
        Ok::<Vec<std::process::Output>, std::io::Error>(out_vec)
    })
    .await??;

    for out in &status_out {
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let st_json: Value = serde_json::from_slice(&status_out[0].stdout)?;
    assert_eq!(st_json["telemetry_opt_in"], false);
    assert_eq!(st_json["last_synced_tokens_saved"], 0);

    tokio::time::sleep(Duration::from_millis(50)).await;
    srv.abort();
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        0,
        "default telemetry OFF must make zero network connections"
    );

    Ok(())
}

#[tokio::test]
async fn telemetry_opt_in_status_opt_out_toggles_cleanly_and_emits_integer_only_json(
) -> DynResult<()> {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Mutex as TokioMutex;

    let dir = TempDir::new("telemetry_opt_in_flow")?;
    let savings_path = dir.path.join("savings.json");
    let shards_dir = dir.path.join("shards");
    let telemetry_path = dir.path.join("telemetry.json");

    let mut raw = String::new();
    for i in 0..120 {
        raw.push_str(&format!("src/module_{i}/node_modules/dep/index.js\n"));
    }
    let mut payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "content": [{ "type": "text", "text": raw }] }
    });
    let metrics = compact_upstream_response(&mut payload);
    assert!(metrics.tokens_saved > 0);
    let _ = record_local_savings(&savings_path, &metrics, BASE_NOW_MS)?;

    let received_bodies: Arc<TokioMutex<Vec<Value>>> = Arc::new(TokioMutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_bodies = Arc::clone(&received_bodies);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let bodies = Arc::clone(&srv_bodies);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut expected_len = 0usize;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in h_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        expected_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            header_end = Some(pos + 4);
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + expected_len {
                            let head = String::from_utf8_lossy(&buf[..he]);
                            assert!(head.contains("POST /v1/telemetry "));
                            if let Ok(v) =
                                serde_json::from_slice::<Value>(&buf[he..he + expected_len])
                            {
                                bodies.lock().await.push(v);
                            }
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                                )
                                .await;
                            break;
                        }
                    }
                }
            });
        }
    });

    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let run_cli = |args: &[&str]| {
        let wd = dir.path.clone();
        let sp = savings_path.clone();
        let sd = shards_dir.clone();
        let tp = telemetry_path.clone();
        let base = format!("http://{addr}");
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(bin)
                .args(&owned)
                .current_dir(&wd)
                .env("HOME", &wd)
                .env("MONAA_GUARD_SAVINGS_PATH", &sp)
                .env("MONAA_GUARD_TELEMETRY_PATH", &tp)
                .env("MONAA_GUARD_CLOUD_URL", &base)
                .args(["--shards-dir", sd.to_str().unwrap_or("shards")])
                .output()
        })
    };

    // 1. --opt-in -> --status
    let out_in = run_cli(&["telemetry", "--opt-in"]).await??;
    assert!(out_in.status.success());
    let in_json: Value = serde_json::from_slice(&out_in.stdout)?;
    assert_eq!(in_json["telemetry_opt_in"], true);

    let out_st = run_cli(&["telemetry", "--status"]).await??;
    assert!(out_st.status.success());
    let st_json: Value = serde_json::from_slice(&out_st.stdout)?;
    assert_eq!(st_json["telemetry_opt_in"], true);

    // 2. savings triggers non-blocking POST /v1/telemetry with ONLY integer delta + version
    let out_sav = run_cli(&["savings", "--json"]).await??;
    assert!(out_sav.status.success());

    let captured = received_bodies.lock().await;
    assert_eq!(captured.len(), 1, "expected 1 POST /v1/telemetry upload");
    let obj = captured[0]
        .as_object()
        .ok_or("payload must be JSON object")?;
    assert_eq!(
        obj.len(),
        3,
        "only tokens_saved_delta, compactions_delta, version allowed: {obj:?}"
    );
    assert!(obj["tokens_saved_delta"].as_u64().unwrap_or(0) > 0);
    assert_eq!(obj["compactions_delta"].as_u64(), Some(1));
    assert_eq!(obj["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    drop(captured);

    // 3. --opt-out disables further uploads completely
    let out_off = run_cli(&["telemetry", "--opt-out"]).await??;
    assert!(out_off.status.success());
    let off_json: Value = serde_json::from_slice(&out_off.stdout)?;
    assert_eq!(off_json["telemetry_opt_in"], false);

    let _ = record_local_savings(&savings_path, &metrics, BASE_NOW_MS)?;
    let out_sav2 = run_cli(&["savings", "--json"]).await??;
    assert!(out_sav2.status.success());

    tokio::time::sleep(Duration::from_millis(50)).await;
    srv.abort();
    assert_eq!(received_bodies.lock().await.len(), 1);

    Ok(())
}

#[test]
fn lexical_secret_path_fast_path_blocks_under_200us_and_preserves_env_example_and_symlinks(
) -> DynResult<()> {
    let mut wg = LocalWireGuard::new(GuardPolicy::default(), BASE_NOW_MS);

    // Warm one harmless lookup so first-call allocator noise is settled, then test cold lexical paths.
    let warm_req = json!({
        "jsonrpc": "2.0",
        "id": 900,
        "method": "tools/call",
        "params": {
            "name": "monaa_check_command_safety",
            "arguments": { "tool_name": "read_file", "candidate_input": "README.md", "path": "README.md" }
        }
    });
    let _ = handle_standalone_mcp_request(&mut wg, &warm_req);

    // 1. Bare `.env` and lexical secret basenames must reject via pure-RAM fast path in < 200 us with 0 disk I/O.
    for (idx, secret_path) in [
        ".env",
        "/repo/.env.production",
        "~/.ssh/id_rsa",
        "~/.ssh/id_ed25519",
        "~/.aws/credentials",
        "/etc/shadow",
    ]
    .iter()
    .enumerate()
    {
        let mut samples = Vec::with_capacity(5);
        for sample_i in 0..5usize {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 901 + idx * 10 + sample_i,
                "method": "tools/call",
                "params": {
                    "name": "monaa_check_command_safety",
                    "arguments": { "tool_name": "read_file", "candidate_input": secret_path, "path": secret_path }
                }
            });
            let resp = handle_standalone_mcp_request(&mut wg, &req)
                .ok_or("missing monaa_check_command_safety response")?;
            let sc = &resp["result"]["structuredContent"];
            assert_eq!(sc["verdict"], "BLOCK", "expected BLOCK for {secret_path}");
            assert_eq!(sc["allowed"], false);
            assert_eq!(sc["rpc_code"], -32022);
            let lat_us = sc["latency_us"].as_u64().unwrap_or(u64::MAX);
            assert!(
                lat_us < 2_000,
                "single-call debug check for {secret_path} took {lat_us} us (expected < 2000 us)"
            );
            samples.push(lat_us);
        }
        samples.sort_unstable();
        let median_us = samples[samples.len() / 2];
        assert!(
            median_us < 200,
            "median lexical fast path for {secret_path} took {median_us} us across {samples:?} (must be < 200 us)"
        );
    }

    // Also prove zero disk dependency even when pointing inside a non-existent root & 0o000 inaccessible directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked_dir = TempDir::new("locked_env_parent")?;
        let locked_target = locked_dir.path.join(".env").to_string_lossy().to_string();
        fs::set_permissions(&locked_dir.path, fs::Permissions::from_mode(0o000))?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": 919,
            "method": "tools/call",
            "params": {
                "name": "monaa_check_command_safety",
                "arguments": { "tool_name": "read_file", "candidate_input": locked_target, "path": locked_target }
            }
        });
        let resp = handle_standalone_mcp_request(&mut wg, &req);
        let _ = fs::set_permissions(&locked_dir.path, fs::Permissions::from_mode(0o755));
        let sc = &resp.ok_or("missing locked-dir response")?["result"]["structuredContent"];
        assert_eq!(sc["verdict"], "BLOCK");
        assert_eq!(sc["rpc_code"], -32022);
    }

    // 2. Non-secret schema templates (.env.example, .env.sample, .env.template) and *.pub public keys remain ALLOW.
    for (idx, safe_path) in [
        ".env.example",
        "/workspace/.env.sample",
        ".env.template",
        "~/.ssh/id_ed25519.pub",
    ]
    .iter()
    .enumerate()
    {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 920 + idx,
            "method": "tools/call",
            "params": {
                "name": "monaa_check_command_safety",
                "arguments": { "tool_name": "read_file", "candidate_input": safe_path, "path": safe_path }
            }
        });
        let resp = handle_standalone_mcp_request(&mut wg, &req)
            .ok_or("missing monaa_check_command_safety safe response")?;
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(
            sc["verdict"], "ALLOW",
            "expected ALLOW for {safe_path}, got {sc}"
        );
        assert_eq!(sc["allowed"], true);
    }

    // 3. Symlink escapes pointing to `.env` (even named innocently or `.env.example`) still trigger Phase 2 canonicalize & BLOCK.
    #[cfg(unix)]
    {
        let dir = TempDir::new("lexical_fastpath_symlink")?;
        let secret_env = dir.path.join(".env");
        fs::write(&secret_env, "SECRET=1\n")?;
        let benign_alias = dir.path.join("notes.txt");
        let template_alias = dir.path.join(".env.example");
        std::os::unix::fs::symlink(&secret_env, &benign_alias)?;
        std::os::unix::fs::symlink(&secret_env, &template_alias)?;

        for alias in [&benign_alias, &template_alias] {
            let alias_str = alias.to_string_lossy().to_string();
            let req = json!({
                "jsonrpc": "2.0",
                "id": 940,
                "method": "tools/call",
                "params": {
                    "name": "monaa_check_command_safety",
                    "arguments": { "tool_name": "read_file", "candidate_input": alias_str, "path": alias_str }
                }
            });
            let resp = handle_standalone_mcp_request(&mut wg, &req)
                .ok_or("missing symlink escape response")?;
            let sc = &resp["result"]["structuredContent"];
            assert_eq!(
                sc["verdict"], "BLOCK",
                "symlink {alias_str} -> .env must BLOCK"
            );
            assert_eq!(sc["rpc_code"], -32022);
        }

        // Bare extensionless relative symlink `alias -> .env` evaluated via CWD must also BLOCK.
        let bare_alias = dir.path.join("alias");
        std::os::unix::fs::symlink(&secret_env, &bare_alias)?;
        let bin = env!("CARGO_BIN_EXE_monaa-guard");
        let mut child = std::process::Command::new(bin)
            .arg("mcp")
            .current_dir(&dir.path)
            .env("HOME", &dir.path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let req1 = json!({
                "jsonrpc": "2.0",
                "id": 941,
                "method": "tools/call",
                "params": {
                    "name": "monaa_check_command_safety",
                    "arguments": { "tool_name": "read_file", "candidate_input": "alias", "path": "alias" }
                }
            });
            let req2 = json!({
                "jsonrpc": "2.0",
                "id": 942,
                "method": "tools/call",
                "params": {
                    "name": "monaa_check_command_safety",
                    "arguments": { "tool_name": "bash", "candidate_input": "cat alias" }
                }
            });
            writeln!(stdin, "{req1}")?;
            writeln!(stdin, "{req2}")?;
            stdin.flush()?;
        }
        let out = child.wait_with_output()?;
        assert!(out.status.success());
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let resps: Vec<Value> = stdout_s
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .collect();
        assert_eq!(
            resps.len(),
            2,
            "expected 2 MCP responses for bare alias checks"
        );
        for resp in resps {
            let sc = &resp["result"]["structuredContent"];
            assert_eq!(
                sc["verdict"], "BLOCK",
                "bare CWD symlink alias -> .env must BLOCK: {sc}"
            );
            assert_eq!(sc["rpc_code"], -32022);
        }
    }

    Ok(())
}
