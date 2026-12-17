#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use monaa_guard::setup::{
    backup_path_for, claude_desktop_config_path, run_setup, SetupOptions, TargetAction,
};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempHome {
    root: PathBuf,
}

impl TempHome {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("monaa_guard_{prefix}_{pid}_{id}_{nanos}"));
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write_rel(&self, rel: &str, content: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let p = self.root.join(rel);
        self.write_abs(&p, content)?;
        Ok(p)
    }

    fn write_abs(&self, abs: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = abs.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(abs, content)?;
        Ok(())
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const CLAUDE_SAMPLE: &str = r#"{
  "theme": "dark",
  "projects": {
    "/workspace/demo": {
      "allowedTools": ["Read", "Grep"]
    }
  },
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {
        "MCP_LOG_LEVEL": "info"
      },
      "cwd": "/tmp",
      "disabled": false,
      "tools": ["read_file"]
    },
    "monaa_gatekeeper": {
      "command": "monaa-guard",
      "args": ["mcp"]
    },
    "monaa-guard": {
      "command": "/usr/local/bin/monaa-guard",
      "args": ["mcp", "--compact-schema"]
    },
    "remote_docs": {
      "url": "https://docs.example.com/sse",
      "type": "sse"
    }
  }
}
"#;

const CODEX_SAMPLE: &str = r#"model = "gpt-5"
approval_policy = "on-request"

# PostgreSQL MCP server
[mcp_servers.postgres]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/db"]
cwd = "/srv/db"
disabled = false
tools = ["query"]

[mcp_servers.postgres.env]
PGSSLMODE = "disable"

[mcp_servers.monaa_hk_live]
command = "custom-monaa-bin"
args = ["serve"]

[mcp_servers.remote_http]
url = "https://codex.example.com/mcp"
"#;

const HERMES_SAMPLE: &str = r#"# Hermes config test
model: hermes-local
max_turns: 16

mcp_servers:
  # Multi-line args list
  context7:
    command: "npx"
    args:
      - "-y"
      - "@upstash/context7-mcp"
    env:
      DEFAULT_MINIMUM_TOKENS: "1000"
    cwd: /tmp/ctx
    disabled: false

  filesystem:
    command: uvx
    args: ["mcp-server-filesystem", "--root", "/tmp"]
    tools: ["list_dir"]

  monaa-guard:
    command: monaa-guard
    args: ["mcp"]

  remote_sse:
    url: "https://hermes.example.com/sse"

logging:
  level: info
"#;

#[test]
fn setup_wraps_all_supported_agents_respects_dry_run_idempotency_and_skips(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("wrap_all")?;
    let fake_bin = PathBuf::from("/opt/monaa/bin/monaa-guard");

    let claude_path = home.write_rel(".claude.json", CLAUDE_SAMPLE)?;
    let desktop_path = claude_desktop_config_path(home.path(), false);
    home.write_abs(&desktop_path, CLAUDE_SAMPLE)?;
    let cursor_path = home.write_rel(".cursor/mcp.json", CLAUDE_SAMPLE)?;
    let windsurf_path = home.write_rel(".codeium/windsurf/mcp_config.json", CLAUDE_SAMPLE)?;
    let antigravity_path = home.write_rel(".gemini/antigravity/mcp_config.json", CLAUDE_SAMPLE)?;
    let gemini_path = home.write_rel(".gemini/settings.json", CLAUDE_SAMPLE)?;
    let codex_path = home.write_rel(".codex/config.toml", CODEX_SAMPLE)?;
    let hermes_path = home.write_rel(".hermes/config.yaml", HERMES_SAMPLE)?;

    // 1. Dry-run must preview every agent with zero disk writes and zero .bak creation.
    let dry_opts = SetupOptions {
        dry_run: true,
        recoverable: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(fake_bin.clone()),
        ..Default::default()
    };
    let dry_report = run_setup(&dry_opts)?;
    assert_eq!(dry_report.targets.len(), 8);
    assert!(dry_report
        .targets
        .iter()
        .all(|t| t.action == TargetAction::DryRunWrap));
    assert_eq!(fs::read_to_string(&claude_path)?, CLAUDE_SAMPLE);
    assert_eq!(fs::read_to_string(&codex_path)?, CODEX_SAMPLE);
    assert_eq!(fs::read_to_string(&hermes_path)?, HERMES_SAMPLE);
    assert!(!backup_path_for(&claude_path).exists());
    assert!(!backup_path_for(&codex_path).exists());
    assert!(!backup_path_for(&hermes_path).exists());

    // 2. Live setup wraps all 8 files, creates single backups, and preserves metadata.
    let live_opts = SetupOptions {
        dry_run: false,
        recoverable: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(fake_bin.clone()),
        ..Default::default()
    };
    let report = run_setup(&live_opts)?;
    assert_eq!(report.targets.len(), 8);
    assert!(report
        .targets
        .iter()
        .all(|t| t.action == TargetAction::Wrapped && t.backup_created));

    for json_path in [
        &claude_path,
        &desktop_path,
        &cursor_path,
        &windsurf_path,
        &antigravity_path,
        &gemini_path,
    ] {
        assert_eq!(
            fs::read_to_string(backup_path_for(json_path))?,
            CLAUDE_SAMPLE
        );
        let parsed: JsonValue = serde_json::from_str(&fs::read_to_string(json_path)?)?;
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(
            parsed["projects"]["/workspace/demo"]["allowedTools"][0],
            "Read"
        );

        let fs_srv = &parsed["mcpServers"]["filesystem"];
        assert_eq!(fs_srv["command"], "/opt/monaa/bin/monaa-guard");
        assert_eq!(
            fs_srv["args"],
            serde_json::json!([
                "proxy",
                "--recoverable",
                "--",
                "npx",
                "-y",
                "@modelcontextprotocol/server-filesystem",
                "/tmp"
            ])
        );
        assert_eq!(fs_srv["env"]["MCP_LOG_LEVEL"], "info");
        assert_eq!(fs_srv["cwd"], "/tmp");
        assert_eq!(fs_srv["disabled"], false);
        assert_eq!(fs_srv["tools"][0], "read_file");

        assert_eq!(
            parsed["mcpServers"]["monaa_gatekeeper"]["command"],
            "monaa-guard"
        );
        assert_eq!(
            parsed["mcpServers"]["monaa-guard"]["command"],
            "/usr/local/bin/monaa-guard"
        );
        assert!(parsed["mcpServers"]["remote_docs"].get("command").is_none());
        assert_eq!(
            parsed["mcpServers"]["remote_docs"]["url"],
            "https://docs.example.com/sse"
        );
    }

    // Codex TOML verification
    assert_eq!(
        fs::read_to_string(backup_path_for(&codex_path))?,
        CODEX_SAMPLE
    );
    let codex_tbl: toml::Table = toml::from_str(&fs::read_to_string(&codex_path)?)?;
    assert_eq!(codex_tbl["model"].as_str(), Some("gpt-5"));
    assert_eq!(codex_tbl["approval_policy"].as_str(), Some("on-request"));
    let pg = &codex_tbl["mcp_servers"]["postgres"];
    assert_eq!(pg["command"].as_str(), Some("/opt/monaa/bin/monaa-guard"));
    let pg_args: Vec<&str> = pg["args"]
        .as_array()
        .ok_or("missing codex args")?
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    assert_eq!(
        pg_args,
        vec![
            "proxy",
            "--recoverable",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-postgres",
            "postgresql://localhost/db"
        ]
    );
    assert_eq!(pg["env"]["PGSSLMODE"].as_str(), Some("disable"));
    assert_eq!(pg["cwd"].as_str(), Some("/srv/db"));
    assert_eq!(pg["disabled"].as_bool(), Some(false));
    assert_eq!(
        codex_tbl["mcp_servers"]["monaa_hk_live"]["command"].as_str(),
        Some("custom-monaa-bin")
    );
    assert!(codex_tbl["mcp_servers"]["remote_http"]
        .as_table()
        .is_some_and(|t| !t.contains_key("command")));

    // Hermes YAML verification
    assert_eq!(
        fs::read_to_string(backup_path_for(&hermes_path))?,
        HERMES_SAMPLE
    );
    let hermes_wrapped = fs::read_to_string(&hermes_path)?;
    assert!(hermes_wrapped.contains("model: hermes-local"));
    assert!(hermes_wrapped.contains("logging:\n  level: info"));
    assert!(hermes_wrapped.contains("DEFAULT_MINIMUM_TOKENS: \"1000\""));
    assert!(hermes_wrapped.contains("cwd: /tmp/ctx"));
    assert!(hermes_wrapped.contains(
        r#"args: ["proxy", "--recoverable", "--", "npx", "-y", "@upstash/context7-mcp"]"#
    ));
    assert!(hermes_wrapped.contains(
        r#"args: ["proxy", "--recoverable", "--", "uvx", "mcp-server-filesystem", "--root", "/tmp"]"#
    ));
    assert!(hermes_wrapped.contains("monaa-guard:\n    command: monaa-guard"));
    assert!(hermes_wrapped.contains("url: \"https://hermes.example.com/sse\""));

    // 3. Repeat setup run: 0 double-wraps, AlreadyWrapped action, backup untouched.
    let repeat_opts = SetupOptions {
        dry_run: false,
        recoverable: false,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(fake_bin),
        ..Default::default()
    };
    let second = run_setup(&repeat_opts)?;
    assert!(second
        .targets
        .iter()
        .all(|t| t.action == TargetAction::AlreadyWrapped
            && !t.backup_created
            && t.wrapped_servers.is_empty()));
    assert_eq!(
        fs::read_to_string(backup_path_for(&hermes_path))?,
        HERMES_SAMPLE
    );

    Ok(())
}

#[test]
fn setup_undo_restores_losslessly_and_cleans_backup_files() -> Result<(), Box<dyn std::error::Error>>
{
    let home = TempHome::new("undo_exact")?;
    let claude_path = home.write_rel(".claude.json", CLAUDE_SAMPLE)?;
    let codex_path = home.write_rel(".codex/config.toml", CODEX_SAMPLE)?;
    let hermes_path = home.write_rel(".hermes/config.yaml", HERMES_SAMPLE)?;

    let bin = PathBuf::from("/usr/local/bin/monaa-guard");
    run_setup(&SetupOptions {
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;

    // Dry-run undo changes nothing and keeps .bak files.
    let dry_undo = run_setup(&SetupOptions {
        dry_run: true,
        undo: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(dry_undo.targets.len(), 3);
    assert!(dry_undo
        .targets
        .iter()
        .all(|t| t.action == TargetAction::DryRunRestore));
    assert!(backup_path_for(&claude_path).exists());

    // Live undo restores exact original bytes and deletes .bak files.
    let live_undo = run_setup(&SetupOptions {
        undo: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin),
        ..Default::default()
    })?;
    assert!(live_undo
        .targets
        .iter()
        .all(|t| t.action == TargetAction::RestoredFromBackup && t.backup_removed));
    assert_eq!(fs::read_to_string(&claude_path)?, CLAUDE_SAMPLE);
    assert_eq!(fs::read_to_string(&codex_path)?, CODEX_SAMPLE);
    assert_eq!(fs::read_to_string(&hermes_path)?, HERMES_SAMPLE);
    assert!(!backup_path_for(&claude_path).exists());
    assert!(!backup_path_for(&codex_path).exists());
    assert!(!backup_path_for(&hermes_path).exists());

    Ok(())
}

#[test]
fn setup_undo_preserves_post_setup_edits_unless_force_passed(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("undo_edited")?;
    let claude_path = home.write_rel(".claude.json", CLAUDE_SAMPLE)?;
    let codex_path = home.write_rel(".codex/config.toml", CODEX_SAMPLE)?;
    let hermes_path = home.write_rel(".hermes/config.yaml", HERMES_SAMPLE)?;
    let bin = PathBuf::from("/usr/local/bin/monaa-guard");

    run_setup(&SetupOptions {
        recoverable: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;

    // Simulate user adding a brand-new server AFTER running setup in all three formats.
    let mut claude_json: JsonValue = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    if let Some(servers) = claude_json["mcpServers"].as_object_mut() {
        servers.insert(
            "sqlite_user_added".to_string(),
            serde_json::json!({
                "command": "uvx",
                "args": ["mcp-server-sqlite", "--db-path", "/tmp/a.db"]
            }),
        );
    }
    fs::write(&claude_path, serde_json::to_string_pretty(&claude_json)?)?;

    let mut codex_raw = fs::read_to_string(&codex_path)?;
    codex_raw.push_str(
        "\n[mcp_servers.sqlite_user_added]\ncommand = \"uvx\"\nargs = [\"mcp-server-sqlite\"]\n",
    );
    fs::write(&codex_path, &codex_raw)?;

    let mut hermes_raw = fs::read_to_string(&hermes_path)?;
    hermes_raw.push_str("\n# User added after setup\n");
    fs::write(&hermes_path, &hermes_raw)?;

    // Safe undo (force=false) unwraps existing wrapped servers WITHOUT clobbering post-setup edits.
    let undo_safe = run_setup(&SetupOptions {
        undo: true,
        force: false,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert!(undo_safe
        .targets
        .iter()
        .all(|t| t.action == TargetAction::UnwrappedInPlace && t.post_setup_edits_preserved));

    let post_claude: JsonValue = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    assert_eq!(post_claude["mcpServers"]["filesystem"]["command"], "npx");
    assert_eq!(
        post_claude["mcpServers"]["filesystem"]["args"],
        serde_json::json!(["-y", "@modelcontextprotocol/server-filesystem", "/tmp"])
    );
    assert_eq!(
        post_claude["mcpServers"]["sqlite_user_added"]["command"],
        "uvx"
    );

    let post_codex: toml::Table = toml::from_str(&fs::read_to_string(&codex_path)?)?;
    assert_eq!(
        post_codex["mcp_servers"]["postgres"]["command"].as_str(),
        Some("npx")
    );
    assert_eq!(
        post_codex["mcp_servers"]["sqlite_user_added"]["command"].as_str(),
        Some("uvx")
    );

    let post_hermes = fs::read_to_string(&hermes_path)?;
    assert!(post_hermes.contains("# User added after setup"));
    assert!(post_hermes.contains(r#"command: "npx""#));
    assert!(post_hermes.contains(r#"args: ["-y", "@upstash/context7-mcp"]"#));

    // Now test `--force`: re-wrap, mutate, and force verbatim backup restore.
    run_setup(&SetupOptions {
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    fs::write(
        &hermes_path,
        format!(
            "{}\n# extra forced away\n",
            fs::read_to_string(&hermes_path)?
        ),
    )?;
    let forced = run_setup(&SetupOptions {
        undo: true,
        force: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(bin),
        ..Default::default()
    })?;
    assert!(forced
        .targets
        .iter()
        .any(|t| t.agent == "Hermes Agent" && t.action == TargetAction::RestoredFromBackup));
    assert!(!fs::read_to_string(&hermes_path)?.contains("# extra forced away"));

    Ok(())
}

#[test]
fn setup_project_flag_controls_project_mcp_json() -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("proj_home")?;
    let proj = TempHome::new("proj_dir")?;
    let proj_mcp = proj.write_rel(".mcp.json", CLAUDE_SAMPLE)?;
    let bin = PathBuf::from("/usr/local/bin/monaa-guard");

    run_setup(&SetupOptions {
        project: false,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(fs::read_to_string(&proj_mcp)?, CLAUDE_SAMPLE);

    let with_proj = run_setup(&SetupOptions {
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(with_proj.targets.len(), 1);
    assert_eq!(with_proj.targets[0].action, TargetAction::Wrapped);

    let undo_proj = run_setup(&SetupOptions {
        undo: true,
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin),
        ..Default::default()
    })?;
    assert_eq!(
        undo_proj.targets[0].action,
        TargetAction::RestoredFromBackup
    );
    assert_eq!(fs::read_to_string(&proj_mcp)?, CLAUDE_SAMPLE);

    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_setup_wraps_and_proxy_dash_dash_executes_end_to_end(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("cli_e2e")?;
    let claude_path = home.write_rel(".claude.json", CLAUDE_SAMPLE)?;
    let bin_path = env!("CARGO_BIN_EXE_monaa-guard");

    // Verify MONAA_SETUP_HOME_OVERRIDE isolates subprocess CLI completely without `--home-dir`.
    let out = Command::new(bin_path)
        .args(["setup", "--recoverable"])
        .env("MONAA_SETUP_HOME_OVERRIDE", home.path())
        .output()?;
    assert!(
        out.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("WRAPPED 1 server(s)"));

    let wrapped_json: JsonValue = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    assert_eq!(
        wrapped_json["mcpServers"]["filesystem"]["command"]
            .as_str()
            .map(|s| Path::new(s).file_name().and_then(|n| n.to_str())),
        Some(Some("monaa-guard"))
    );

    // Spawn `monaa-guard proxy --recoverable -- /bin/sh -c '<POSIX MCP responder>'` and test wire flow.
    let mock_script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo_tool","description":"echo","inputSchema":{"type":"object"}}]}}'
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"status\":\"ok\",\"msg\":\"wrapped proxy alive\"}"}]}}'
      ;;
  esac
done
"#;

    let shards_dir = home.path().join("shards");
    fs::create_dir_all(&shards_dir)?;
    let mut child = Command::new(bin_path)
        .args([
            "--shards-dir",
            shards_dir.to_string_lossy().as_ref(),
            "proxy",
            "--recoverable",
            "--",
            "/bin/sh",
            "-c",
            mock_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("missing proxy stdin")?;
    let stdout = child.stdout.take().ok_or("missing proxy stdout")?;
    let mut reader = BufReader::new(stdout);

    for req in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_tool","arguments":{}}}"#,
    ] {
        stdin.write_all(req.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
    }
    drop(stdin);

    let mut lines = Vec::new();
    let mut buf = String::new();
    while reader.read_line(&mut buf)? > 0 {
        let trimmed = buf.trim().to_string();
        if !trimmed.is_empty() {
            lines.push(trimmed);
        }
        buf.clear();
    }
    let status = child.wait()?;
    assert!(status.success(), "proxy status failed: {status}");
    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC responses, got {lines:?}"
    );

    let tools_resp: JsonValue = serde_json::from_str(&lines[1])?;
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    // `--recoverable` exposes only `monaa_recover_lines` on top of upstream tools.
    assert_eq!(tool_names, vec!["echo_tool", "monaa_recover_lines"]);

    let call_resp: JsonValue = serde_json::from_str(&lines[2])?;
    assert!(call_resp["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|t| t.contains("wrapped proxy alive")));

    // Clean CLI undo restores original config.
    let undo_out = Command::new(bin_path)
        .args(["setup", "--undo"])
        .env("MONAA_SETUP_HOME_OVERRIDE", home.path())
        .output()?;
    assert!(undo_out.status.success());
    assert_eq!(fs::read_to_string(&claude_path)?, CLAUDE_SAMPLE);

    Ok(())
}

#[test]
fn real_host_agent_configs_remain_untouched_by_setup_tests(
) -> Result<(), Box<dyn std::error::Error>> {
    // Capture mtime of real host agent configs if they exist, run setup against isolated temp home,
    // and assert zero mutation on real user `$HOME` files.
    let real_home = std::env::var_os("HOME").map(PathBuf::from);
    let mut before: BTreeMap<PathBuf, Option<SystemTime>> = BTreeMap::new();
    if let Some(ref rh) = real_home {
        for rel in [
            ".claude.json",
            ".cursor/mcp.json",
            ".hermes/config.yaml",
            ".codex/config.toml",
            ".gemini/config/mcp_config.json",
            ".gemini/antigravity/mcp_config.json",
        ] {
            let p = rh.join(rel);
            let mtime = fs::metadata(&p).ok().and_then(|m| m.modified().ok());
            before.insert(p, mtime);
        }
    }

    let isolated = TempHome::new("host_guard")?;
    isolated.write_rel(".claude.json", CLAUDE_SAMPLE)?;
    let _ = run_setup(&SetupOptions {
        home_dir: Some(isolated.path().to_path_buf()),
        ..Default::default()
    })?;

    for (path, orig_mtime) in before {
        let now_mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        assert_eq!(
            orig_mtime,
            now_mtime,
            "host config {} was unexpectedly modified during setup test",
            path.display()
        );
    }

    Ok(())
}

#[test]
fn setup_handles_universal_antigravity_config_and_dual_paths_with_undo(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("ag_dual")?;
    let fake_bin = PathBuf::from("/opt/monaa/bin/monaa-guard");
    let cfg_path = home.write_rel(".gemini/config/mcp_config.json", CLAUDE_SAMPLE)?;
    let ag_path = home.write_rel(".gemini/antigravity/mcp_config.json", CLAUDE_SAMPLE)?;

    let dry_report = run_setup(&SetupOptions {
        dry_run: true,
        recoverable: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(fake_bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(dry_report.targets.len(), 2);
    assert!(dry_report
        .targets
        .iter()
        .all(|t| t.agent == "Antigravity" && t.action == TargetAction::DryRunWrap));
    assert_eq!(fs::read_to_string(&cfg_path)?, CLAUDE_SAMPLE);
    assert_eq!(fs::read_to_string(&ag_path)?, CLAUDE_SAMPLE);

    let live_report = run_setup(&SetupOptions {
        dry_run: false,
        recoverable: true,
        home_dir: Some(home.path().to_path_buf()),
        binary_path: Some(fake_bin),
        ..Default::default()
    })?;
    assert_eq!(live_report.targets.len(), 2);
    assert!(live_report
        .targets
        .iter()
        .all(|t| t.action == TargetAction::Wrapped && t.backup_created));

    // Delete legacy file while leaving its .bak to confirm undo still recovers both paths.
    fs::remove_file(&ag_path)?;
    let undo_report = run_setup(&SetupOptions {
        undo: true,
        home_dir: Some(home.path().to_path_buf()),
        ..Default::default()
    })?;
    assert_eq!(undo_report.targets.len(), 2);
    assert!(undo_report
        .targets
        .iter()
        .all(|t| t.action == TargetAction::RestoredFromBackup && t.backup_removed));
    assert_eq!(fs::read_to_string(&cfg_path)?, CLAUDE_SAMPLE);
    assert_eq!(fs::read_to_string(&ag_path)?, CLAUDE_SAMPLE);
    Ok(())
}

#[test]
fn setup_merges_vscode_zed_jsonc_goose_yaml_roo_and_cline_preserving_siblings(
) -> Result<(), Box<dyn std::error::Error>> {
    let home = TempHome::new("multi_ide_home")?;
    let proj = TempHome::new("multi_ide_proj")?;
    let bin = PathBuf::from("/opt/monaa/bin/monaa-guard");

    let vscode_raw = r#"{
  // VS Code Copilot config
  "servers": {
    "existing-node": { "type": "stdio", "command": "node", "args": ["srv.js"] }
  }
}
"#;
    let zed_proj_raw = r#"{
  // User comment in Zed project JSONC!
  "theme": "One Dark",
  "docs_url": "https://zed.dev/docs",
  "context_servers": {
    "existing-zed": { "command": { "path": "npx", "args": [] } }
  },
}
"#;
    let zed_global_raw = r#"{
  /* Global Zed settings */
  "ui_font_size": 15,
}
"#;
    let goose_raw = r#"# Goose config
provider: anthropic
extensions:
  existing_ext:
    type: stdio
    cmd: echo
"#;
    let cline_raw = r#"{
  "mcpServers": {
    "custom_cline": { "command": "python3", "args": ["srv.py"] }
  }
}
"#;

    let vscode_path = proj.write_rel(".vscode/mcp.json", vscode_raw)?;
    let zed_proj_path = proj.write_rel(".zed/settings.json", zed_proj_raw)?;
    fs::create_dir_all(proj.path().join(".roo"))?;
    let roo_proj_path = proj.path().join(".roo").join("mcp.json");
    let zed_global_path = home.write_rel(".config/zed/settings.json", zed_global_raw)?;
    let goose_path = home.write_rel(".config/goose/config.yaml", goose_raw)?;
    let cline_path = home.write_rel(".cline/cline_mcp_settings.json", cline_raw)?;

    // Dry-run writes 0 files and 0 .bak files
    let dry = run_setup(&SetupOptions {
        dry_run: true,
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(dry.targets.len(), 6);
    assert!(dry
        .targets
        .iter()
        .all(|t| t.action == TargetAction::DryRunWrap));
    assert!(!roo_proj_path.exists());
    assert!(!backup_path_for(&vscode_path).exists());
    assert_eq!(fs::read_to_string(&zed_proj_path)?, zed_proj_raw);

    // Live setup merges all 6 targets cleanly with .bak backups on existing files
    let live = run_setup(&SetupOptions {
        dry_run: false,
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert_eq!(live.targets.len(), 6);
    assert!(live
        .targets
        .iter()
        .all(|t| t.action == TargetAction::Wrapped));
    assert!(backup_path_for(&vscode_path).is_file());
    assert!(backup_path_for(&zed_proj_path).is_file());
    assert!(backup_path_for(&goose_path).is_file());
    assert!(!backup_path_for(&roo_proj_path).exists());

    // VS Code Copilot: root `servers` with `type: stdio`, NEVER `mcpServers`
    let vscode_txt = fs::read_to_string(&vscode_path)?;
    assert!(vscode_txt.contains("// VS Code Copilot config"));
    let vscode_json: JsonValue = serde_json::from_str(
        &monaa_guard::setup::strip_jsonc_comments_and_trailing_commas(&vscode_txt),
    )?;
    assert!(vscode_json.get("mcpServers").is_none());
    assert_eq!(vscode_json["servers"]["existing-node"]["command"], "node");
    assert_eq!(vscode_json["servers"]["monaa-guard"]["type"], "stdio");
    assert_eq!(
        vscode_json["servers"]["monaa-guard"]["command"],
        "/opt/monaa/bin/monaa-guard"
    );

    // Zed project + global: JSONC comments & trailing commas preserved
    let zed_proj_txt = fs::read_to_string(&zed_proj_path)?;
    assert!(zed_proj_txt.contains("// User comment in Zed project JSONC!"));
    let zed_proj_json: JsonValue = serde_json::from_str(
        &monaa_guard::setup::strip_jsonc_comments_and_trailing_commas(&zed_proj_txt),
    )?;
    assert_eq!(zed_proj_json["theme"], "One Dark");
    assert_eq!(zed_proj_json["docs_url"], "https://zed.dev/docs");
    assert_eq!(
        zed_proj_json["context_servers"]["existing-zed"]["command"]["path"],
        "npx"
    );
    assert_eq!(
        zed_proj_json["context_servers"]["monaa-guard"]["command"]["path"],
        "/opt/monaa/bin/monaa-guard"
    );

    let zed_global_txt = fs::read_to_string(&zed_global_path)?;
    assert!(zed_global_txt.contains("/* Global Zed settings */"));
    let zed_global_json: JsonValue = serde_json::from_str(
        &monaa_guard::setup::strip_jsonc_comments_and_trailing_commas(&zed_global_txt),
    )?;
    assert_eq!(zed_global_json["ui_font_size"], 15);
    assert_eq!(
        zed_global_json["context_servers"]["monaa-guard"]["command"]["path"],
        "/opt/monaa/bin/monaa-guard"
    );

    // Goose YAML: preserves provider + existing_ext
    let goose_txt = fs::read_to_string(&goose_path)?;
    assert!(goose_txt.contains("# Goose config"));
    assert!(goose_txt.contains("provider: anthropic"));
    assert!(goose_txt.contains("existing_ext:\n    type: stdio\n    cmd: echo"));
    assert!(goose_txt.contains("monaa-guard:"));
    assert!(goose_txt.contains("/opt/monaa/bin/monaa-guard"));

    // Roo Code & Cline: mcpServers + alwaysAllow read-only tools
    let roo_json: JsonValue = serde_json::from_str(&fs::read_to_string(&roo_proj_path)?)?;
    let roo_allow = roo_json["mcpServers"]["monaa-guard"]["alwaysAllow"]
        .as_array()
        .ok_or("missing roo alwaysAllow")?;
    assert!(roo_allow.iter().any(|v| v.as_str() == Some("monaa_doctor")));
    assert!(roo_allow
        .iter()
        .any(|v| v.as_str() == Some("monaa_compact_payload")));

    let cline_json: JsonValue = serde_json::from_str(&fs::read_to_string(&cline_path)?)?;
    assert_eq!(
        cline_json["mcpServers"]["custom_cline"]["command"],
        "python3"
    );
    assert!(cline_json["mcpServers"]["monaa-guard"]["alwaysAllow"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("monaa_doctor"))));

    // Repeat setup is idempotent
    let repeat = run_setup(&SetupOptions {
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin.clone()),
        ..Default::default()
    })?;
    assert!(repeat
        .targets
        .iter()
        .all(|t| t.action == TargetAction::AlreadyWrapped && !t.backup_created));

    // Undo restores original backups cleanly and removes monaa-guard from created Roo file
    let undo = run_setup(&SetupOptions {
        undo: true,
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(bin),
        ..Default::default()
    })?;
    assert!(undo
        .targets
        .iter()
        .any(|t| t.agent == "Zed" && t.action == TargetAction::RestoredFromBackup));
    assert_eq!(fs::read_to_string(&zed_proj_path)?, zed_proj_raw);
    assert_eq!(fs::read_to_string(&vscode_path)?, vscode_raw);
    assert_eq!(fs::read_to_string(&goose_path)?, goose_raw);
    let roo_after_undo: JsonValue = serde_json::from_str(&fs::read_to_string(&roo_proj_path)?)?;
    assert!(roo_after_undo["mcpServers"].get("monaa-guard").is_none());

    Ok(())
}

#[test]
fn audit_scans_multi_agent_logs_and_reflects_setup_score() -> Result<(), Box<dyn std::error::Error>>
{
    let home = TempHome::new("audit_multi")?;
    let proj = TempHome::new("audit_proj")?;

    let mut bloat = String::new();
    for i in 0..180 {
        bloat.push_str(&format!(
            "[[package]]\nname = \"pkg-{i}\"\nversion = \"0.1.{i}\"\nchecksum = \"{}\"\n",
            "b".repeat(64)
        ));
    }
    home.write_rel(
        ".codex/sessions/2026/rollout.jsonl",
        &serde_json::json!({
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "output": bloat
            }
        })
        .to_string(),
    )?;
    proj.write_rel(
        ".aider.chat.history.md",
        "$ cat .env.local\n```sh\nrm -rf /var/tmp\n```\n",
    )?;
    proj.write_rel(
        ".vscode/mcp.json",
        r#"{ "servers": { "demo": { "type": "stdio", "command": "node" } } }"#,
    )?;

    let before = monaa_guard::audit::run_audit(&monaa_guard::audit::AuditOptions {
        since: "30d".to_string(),
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        measure_wire_latency: false,
        ..Default::default()
    })?;
    assert_eq!(before.sessions_scanned, 2);
    assert!(before.estimated_tokens_saveable >= 800);
    assert!(before.security_exposures_found >= 1);
    assert_eq!(before.setup_score, 0);

    run_setup(&SetupOptions {
        project: true,
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        binary_path: Some(PathBuf::from("/usr/local/bin/monaa-guard")),
        ..Default::default()
    })?;

    let after = monaa_guard::audit::run_audit(&monaa_guard::audit::AuditOptions {
        since: "30d".to_string(),
        home_dir: Some(home.path().to_path_buf()),
        project_dir: Some(proj.path().to_path_buf()),
        measure_wire_latency: false,
        ..Default::default()
    })?;
    assert!(after.setup_score > before.setup_score);
    assert!(after.setup_score >= 75);

    Ok(())
}
