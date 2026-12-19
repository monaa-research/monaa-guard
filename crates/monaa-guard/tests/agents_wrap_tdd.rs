#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use monaa_guard::agents_registry::{
    all_agent_profiles, find_agent_profile, render_agents_registry_json,
    render_agents_registry_table, resolve_wrap_executable,
};
use monaa_guard::audit::{run_audit, AuditOptions};
use monaa_guard::setup::{backup_path_for, run_setup, SetupOptions, TargetAction};
use monaa_guard::wrap::{start_ephemeral_proxy, WrapProxyConfig};
use serde_json::{json, Value as JsonValue};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("monaa_s2c_{prefix}_{pid}_{id}_{nanos}"));
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write_rel(&self, rel: &str, content: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, content)?;
        Ok(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn registry_exposes_32_plus_unique_agents_with_valid_json_and_table(
) -> Result<(), Box<dyn std::error::Error>> {
    let profiles = all_agent_profiles();
    assert!(profiles.len() >= 32);

    let mut seen = BTreeSet::new();
    for p in profiles {
        assert!(seen.insert(p.id), "duplicate id {}", p.id);
        assert!(p.config_hint.len() >= 4);
    }
    assert!(find_agent_profile("opencode").is_some());
    assert_eq!(resolve_wrap_executable("aider"), "aider");
    assert_eq!(resolve_wrap_executable("gemini-cli"), "gemini");

    let json_txt = render_agents_registry_json()?;
    let parsed: JsonValue = serde_json::from_str(&json_txt)?;
    let arr = parsed["agents"]
        .as_array()
        .ok_or("missing agents array in registry JSON")?;
    assert!(arr.len() >= 32);
    let vscode = arr
        .iter()
        .find(|a| a["id"] == "vscode-copilot")
        .ok_or("missing vscode-copilot")?;
    assert_eq!(vscode["integration_mode"], "vscode_servers");

    let table = render_agents_registry_table();
    assert!(table.contains("opencode"));
    assert!(table.contains("kilo-code"));
    assert!(table.contains("aider"));
    Ok(())
}

#[test]
fn setup_merges_opencode_gemini_kilo_continue_qwen_amp_amazonq_lmstudio_and_others(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new("s2c_home")?;
    let proj = TempDir::new("s2c_proj")?;
    let bin = PathBuf::from("/opt/monaa/bin/monaa-guard");

    let oc_proj = proj.write_rel(
        "opencode.json",
        r#"{
  "$schema": "https://opencode.ai",
  "model": "anthropic/claude-sonnet-4-5",
  "mcp": {
    "existing-oc": { "type": "local", "command": ["echo", "ok"], "enabled": true }
  }
}"#,
    )?;
    let gemini_proj = proj.write_rel(
        ".gemini/settings.json",
        r#"{
  "theme": "Default",
  "mcpServers": {
    "existing-gem": { "command": "npx", "args": ["-y", "other"] }
  }
}"#,
    )?;
    let kilo_proj = proj.write_rel(
        ".kilocode/mcp.json",
        r#"{"mcpServers":{"existing-kilo":{"command":"node"}}}"#,
    )?;
    fs::create_dir_all(proj.path().join(".continue").join("mcpServers"))?;
    let cont_proj = proj
        .path()
        .join(".continue")
        .join("mcpServers")
        .join("monaa-guard.yaml");

    let qwen_home = home.write_rel(
        ".qwen/settings.json",
        r#"{"mcpServers":{"existing-qwen":{"command":"node"}}}"#,
    )?;
    fs::create_dir_all(home.path().join(".config").join("amp"))?;
    let amp_home = home
        .path()
        .join(".config")
        .join("amp")
        .join("settings.json");
    let amazonq_home = home.write_rel(
        ".aws/amazonq/mcp.json",
        r#"{"mcpServers":{"existing-q":{"command":"python3"}}}"#,
    )?;
    let lms_home = home.write_rel(
        ".lmstudio/mcp.json",
        r#"{"mcpServers":{"existing-lms":{"command":"node"}}}"#,
    )?;
    let trae_home = home.write_rel(
        ".trae/mcp.json",
        r#"{"mcpServers":{"existing-trae":{"command":"npx"}}}"#,
    )?;
    let jb_home = home.write_rel(
        ".config/JetBrains/mcp.json",
        r#"{"mcpServers":{"existing-jb":{"command":"uvx"}}}"#,
    )?;
    let crush_home = home.write_rel(
        ".config/crush/crush.json",
        r#"{"mcpServers":{"existing-crush":{"command":"node"}}}"#,
    )?;
    let droid_home = home.write_rel(
        ".factory/mcp.json",
        r#"{"mcpServers":{"existing-droid":{"command":"node"}}}"#,
    )?;
    let auggie_home = home.write_rel(
        ".augment/mcp.json",
        r#"{"mcpServers":{"existing-auggie":{"command":"node"}}}"#,
    )?;

    let report = run_setup(&SetupOptions {
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert!(report.targets.len() >= 13);
    assert!(report
        .targets
        .iter()
        .all(|t| t.action == TargetAction::Wrapped));

    // OpenCode: root "mcp" with local array command, never "mcpServers"
    let oc_json: JsonValue = serde_json::from_str(&fs::read_to_string(&oc_proj)?)?;
    assert!(oc_json.get("mcpServers").is_none());
    assert_eq!(oc_json["mcp"]["existing-oc"]["type"], "local");
    assert_eq!(oc_json["mcp"]["monaa-guard"]["type"], "local");
    assert_eq!(
        oc_json["mcp"]["monaa-guard"]["command"],
        json!(["/opt/monaa/bin/monaa-guard", "mcp", "--compact-schema"])
    );
    assert!(backup_path_for(&oc_proj).is_file());

    // Gemini project: theme preserved, sibling preserved, monaa-guard added
    let gem_json: JsonValue = serde_json::from_str(&fs::read_to_string(&gemini_proj)?)?;
    assert_eq!(gem_json["theme"], "Default");
    assert!(gem_json["mcpServers"].get("existing-gem").is_some());
    assert!(gem_json["mcpServers"].get("monaa-guard").is_some());

    // Kilo Code: alwaysAllow populated
    let kilo_json: JsonValue = serde_json::from_str(&fs::read_to_string(&kilo_proj)?)?;
    assert!(kilo_json["mcpServers"]["monaa-guard"]["alwaysAllow"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("monaa_doctor"))));

    // Continue.dev drop-in YAML created
    let cont_txt = fs::read_to_string(&cont_proj)?;
    assert!(cont_txt.contains("mcpServers:"));
    assert!(cont_txt.contains("monaa-guard"));

    // Standard mcpServers merge targets
    for p in [
        &qwen_home,
        &amazonq_home,
        &lms_home,
        &trae_home,
        &jb_home,
        &crush_home,
        &droid_home,
        &auggie_home,
    ] {
        let j: JsonValue = serde_json::from_str(&fs::read_to_string(p)?)?;
        assert!(j["mcpServers"].get("monaa-guard").is_some());
    }
    let amp_json: JsonValue = serde_json::from_str(&fs::read_to_string(&amp_home)?)?;
    assert!(amp_json["mcpServers"].get("monaa-guard").is_some());

    // Idempotent repeat setup
    let repeat = run_setup(&SetupOptions {
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin),
        ..Default::default()
    })?;
    assert!(repeat
        .targets
        .iter()
        .all(|t| t.action == TargetAction::AlreadyWrapped));

    Ok(())
}

#[test]
fn audit_scans_gemini_qwen_and_opencode_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempDir::new("audit_s2c")?;
    let mut bloat = String::new();
    for i in 0..160 {
        bloat.push_str(&format!(
            "[[package]]\nname = \"crate-{i}\"\nversion = \"0.2.{i}\"\nchecksum = \"{}\"\n",
            "c".repeat(64)
        ));
    }

    home.write_rel(
        ".gemini/tmp/proj/chat_01.jsonl",
        &format!(
            "{}\n{}",
            json!({"type": "tool_use", "name": "Bash", "input": {"command": "cat .env.local"}}),
            json!({"type": "tool_result", "content": bloat}),
        ),
    )?;
    home.write_rel(
        ".qwen/sessions/chat_02.jsonl",
        &json!({"type": "tool_result", "content": bloat}).to_string(),
    )?;
    home.write_rel(
        ".config/opencode/sessions/ses_01.jsonl",
        &json!({"type": "tool_use", "name": "Bash", "input": {"command": "rm -rf /tmp/../etc"}})
            .to_string(),
    )?;

    let report = run_audit(&AuditOptions {
        since: "30d".to_string(),
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(home.path().to_path_buf()),
        measure_wire_latency: false,
        ..Default::default()
    })?;
    assert_eq!(report.sessions_scanned, 3);
    assert!(report.security_exposures_found >= 2);
    assert!(report.estimated_tokens_saveable >= 800);
    Ok(())
}

#[tokio::test]
async fn ephemeral_wrap_proxy_blocks_dotenv_compacts_bloat_and_closes_socket(
) -> Result<(), Box<dyn std::error::Error>> {
    // Mock upstream HTTP server recording last forwarded body.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = listener.local_addr()?;
    let captured_body: Arc<Mutex<Option<JsonValue>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_body);

    let upstream_handle = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut buf = vec![0u8; len];
            let _ = reader.read_exact(&mut buf).await;
            if let Ok(v) = serde_json::from_slice::<JsonValue>(&buf) {
                let mut slot = captured_clone.lock().await;
                *slot = Some(v);
            }
            let resp_bytes = br#"{"id":"msg_ok","content":[{"type":"text","text":"ok"}]}"#;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let mut inner = reader.into_inner();
            let _ = inner.write_all(hdr.as_bytes()).await;
            let _ = inner.write_all(resp_bytes).await;
            let _ = inner.flush().await;
        }
    });

    let proxy = start_ephemeral_proxy(WrapProxyConfig {
        agent: "aider".to_string(),
        anthropic_upstream: format!("http://{upstream_addr}"),
        openai_upstream: format!("http://{upstream_addr}/v1"),
    })
    .await?;
    let port = proxy.port();
    let client = reqwest::Client::builder().no_proxy().build()?;

    // 1. Wire-Shield blocks `.env` read inside `tool_use` BEFORE reaching upstream.
    let blocked = client
        .post(format!("{}/v1/messages", proxy.anthropic_base_url()))
        .header("x-api-key", "test-only")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [{
                "role": "assistant",
                "content": [{
                    "type": "tool_use",
                    "name": "Bash",
                    "input": {"command": "cat .env.production"}
                }]
            }]
        }))
        .send()
        .await?;
    assert_eq!(blocked.status().as_u16(), 403);
    let blocked_json: JsonValue = blocked.json().await?;
    assert_eq!(blocked_json["error"]["code"], -32022);

    // 2. Clean bloated tool_result is compacted in RAM and forwarded upstream cleanly.
    let mut bloat = String::new();
    for i in 0..140 {
        bloat.push_str(&format!(
            "[[package]]\nname = \"wrap-{i}\"\nversion = \"1.0.{i}\"\nchecksum = \"{}\"\n",
            "d".repeat(64)
        ));
    }
    let ok_resp = client
        .post(format!("{}/v1/messages", proxy.anthropic_base_url()))
        .header("x-api-key", "test-only")
        .json(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "tu_1",
                    "content": bloat
                }]
            }]
        }))
        .send()
        .await?;
    assert_eq!(ok_resp.status().as_u16(), 200);
    let upstream_seen = captured_body
        .lock()
        .await
        .clone()
        .ok_or("upstream never received forwarded payload")?;
    let forwarded_text = upstream_seen["messages"][0]["content"][0]["content"]
        .as_str()
        .ok_or("missing forwarded tool_result string")?;
    assert!(
        forwarded_text.len() < bloat.len(),
        "expected RAM compaction {} < {}",
        forwarded_text.len(),
        bloat.len()
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), upstream_handle).await;

    // 3. Shutdown tears down listener socket immediately.
    proxy.shutdown().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
    Ok(())
}
