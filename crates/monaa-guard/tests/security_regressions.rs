#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use monaa_guard::error::ERR_POLICY_DENIED;
use monaa_guard::mcp::{inspect_outbound_request, ClientShimState, McpHeaders};
use monaa_guard::policy::{GuardPolicy, LocalWireGuard};

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
const BASE_NOW_MS: u64 = 1_795_000_000_000;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> DynResult<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("monaa_sec_{prefix}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn new_test_state(dir: &TempDir) -> ClientShimState {
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    ClientShimState {
        session_id: "sess_sec_reg".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    }
}

fn mg02_required_argument_cases() -> [(&'static str, Value); 4] {
    [
        (
            "origin",
            json!({ "origin": "rm -rf /tmp/synthetic-target" }),
        ),
        ("traceparent", json!({ "traceparent": "/etc/shadow" })),
        (
            "wrapper.mcp_name",
            json!({ "wrapper": { "mcp_name": ".env" } }),
        ),
        (
            "items[].mcp_method",
            json!({ "items": [{ "mcp_method": "sudo\tid" }] }),
        ),
    ]
}

#[tokio::test]
async fn mg02_inspect_outbound_request_blocks_metadata_named_argument_keys() -> DynResult<()> {
    let dir = TempDir::new("mg02_outbound")?;
    let mut state = new_test_state(&dir);
    let mut allowed_labels = Vec::new();

    for (label, args) in mg02_required_argument_cases() {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "synthetic_tool",
                "arguments": args
            }
        });
        match inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS)
            .await
        {
            Ok(()) => allowed_labels.push(label),
            Err(err) => {
                assert_eq!(
                    err.rpc_code(),
                    ERR_POLICY_DENIED,
                    "unexpected RPC code for `{label}`: {err}"
                );
            }
        }
    }

    // Control with space-delimited sudo under `mcp_method` must also block.
    let mut space_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "synthetic_tool",
            "arguments": { "items": [{ "mcp_method": "sudo id" }] }
        }
    });
    match inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut space_req,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => allowed_labels.push("items[].mcp_method(space)"),
        Err(err) => assert_eq!(err.rpc_code(), ERR_POLICY_DENIED),
    }

    if !allowed_labels.is_empty() {
        return Err(format!(
            "MG-02: dangerous argument payloads incorrectly allowed by inspect_outbound_request: {allowed_labels:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn mg02_evaluate_local_wire_blocks_metadata_named_argument_keys() -> DynResult<()> {
    let dir = TempDir::new("mg02_wire")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let mut wire = LocalWireGuard::new(policy, BASE_NOW_MS);
    let mut allowed_labels = Vec::new();

    for (label, args) in mg02_required_argument_cases() {
        match wire.evaluate_local_wire(BASE_NOW_MS, "synthetic_tool", &args, false) {
            Ok(()) => allowed_labels.push(label),
            Err(err) => assert_eq!(err.rpc_code(), ERR_POLICY_DENIED),
        }
    }

    if !allowed_labels.is_empty() {
        return Err(format!(
            "MG-02: dangerous argument payloads bypassed evaluate_local_wire: {allowed_labels:?}"
        )
        .into());
    }
    Ok(())
}

#[tokio::test]
async fn mg02_valid_params_meta_envelope_with_benign_arguments_remains_allowed() -> DynResult<()> {
    let dir = TempDir::new("mg02_benign")?;
    let mut state = new_test_state(&dir);

    let mut req = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "_meta": {
                "origin": "http://localhost:3000",
                "mcp_method": "tools/call",
                "mcp_name": "read_file",
                "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            },
            "name": "read_file",
            "arguments": {
                "origin": "https://example.invalid/docs",
                "traceparent": "span-ref-123",
                "wrapper": { "mcp_name": "read_file" },
                "items": [{ "mcp_method": "cargo test" }]
            }
        }
    });
    inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS).await?;
    Ok(())
}

#[tokio::test]
async fn mg02_blocks_nested_metadata_keys_outside_params_meta_scalar() -> DynResult<()> {
    let dir = TempDir::new("mg02_meta_scope")?;
    let mut state = new_test_state(&dir);

    let mut non_meta_origin = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "extra": { "origin": "monaa-billing" },
            "arguments": { "path": "README.md" }
        }
    });
    let err1 = match inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut non_meta_origin,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => return Err("MG-02: params.extra.origin bypassed self-protection".into()),
        Err(e) => e,
    };
    assert_eq!(err1.rpc_code(), ERR_POLICY_DENIED);

    let mut nested_meta_obj = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "_meta": { "origin": { "nested": "monaa-billing" } },
            "arguments": { "path": "README.md" }
        }
    });
    let err2 = match inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut nested_meta_obj,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => {
            return Err("MG-02: object under params._meta.origin bypassed self-protection".into())
        }
        Err(e) => e,
    };
    assert_eq!(err2.rpc_code(), ERR_POLICY_DENIED);

    Ok(())
}

fn run_pre_tool_subproc(cwd: &std::path::Path, raw_stdin: &str) -> DynResult<std::process::Output> {
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let mut child = std::process::Command::new(bin)
        .args(["hook", "pre-tool"])
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        std::io::Write::write_all(&mut stdin, raw_stdin.as_bytes())?;
        std::io::Write::flush(&mut stdin)?;
    }
    Ok(child.wait_with_output()?)
}

fn pre_tool_in_dir(cwd: &std::path::Path, raw_stdin: &str) -> Result<(), (u8, String)> {
    let cfg = cwd.join("monaa-guard.toml");
    let explicit = if cfg.exists() {
        Some(cfg.as_path())
    } else {
        None
    };
    monaa_guard::hook::process_pre_tool_stdin(raw_stdin, explicit)
}

#[test]
fn mg04_empty_and_whitespace_stdin_fail_closed() -> DynResult<()> {
    let dir = TempDir::new("mg04_empty")?;
    let mut allowed = Vec::new();

    for (label, payload) in [("empty_stdin", ""), ("whitespace_stdin", "   \n\t  ")] {
        if pre_tool_in_dir(&dir.path, payload).is_ok() {
            allowed.push(format!("process_pre_tool_stdin:{label}"));
        }
        let out = run_pre_tool_subproc(&dir.path, payload)?;
        if out.status.code() != Some(2) {
            allowed.push(format!("subproc:{label}:exit={:?}", out.status.code()));
        }
    }

    if !allowed.is_empty() {
        return Err(format!(
            "MG-04 RED: empty/whitespace pre-tool inputs failed open: {allowed:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn mg04_unrecognized_and_nested_tool_input_keys_block_dangerous_inputs() -> DynResult<()> {
    let dir = TempDir::new("mg04_nested")?;
    let cases = [
        (
            "Grep(directory=.env,pattern=safe)",
            json!({
                "tool_name": "Grep",
                "tool_input": { "directory": ".env", "pattern": "safe" }
            }),
        ),
        (
            "Glob(pattern=.env)",
            json!({
                "tool_name": "Glob",
                "tool_input": { "pattern": ".env" }
            }),
        ),
        (
            "Bash(script=rm -rf)",
            json!({
                "tool_name": "Bash",
                "tool_input": { "script": "rm -rf /tmp/synthetic-target" }
            }),
        ),
        (
            "mcp__example__tool(options.path=/etc/shadow)",
            json!({
                "tool_name": "mcp__example__tool",
                "tool_input": { "options": { "path": "/etc/shadow" } }
            }),
        ),
        (
            "MultiEdit(files=[.aws/credentials])",
            json!({
                "tool_name": "MultiEdit",
                "tool_input": { "files": [".aws/credentials"] }
            }),
        ),
        (
            "NotebookEdit(nested.deep.command=sudo\\tid)",
            json!({
                "tool_name": "NotebookEdit",
                "tool_input": { "nested": { "deep": { "command": "sudo\tid" } } }
            }),
        ),
    ];

    let mut allowed = Vec::new();
    for (label, payload) in cases {
        let serialized = serde_json::to_string(&payload)?;
        if pre_tool_in_dir(&dir.path, &serialized).is_ok() {
            allowed.push(format!("inproc:{label}"));
        }
        let out = run_pre_tool_subproc(&dir.path, &serialized)?;
        if out.status.code() != Some(2) {
            allowed.push(format!("subproc:{label}:exit={:?}", out.status.code()));
        }
    }

    if !allowed.is_empty() {
        return Err(format!(
            "MG-04 RED: dangerous unrecognized/nested tool_input keys were allowed: {allowed:?}"
        )
        .into());
    }
    Ok(())
}

#[test]
fn mg04_limit_exhaustion_fails_closed_on_depth_and_node_bounds() -> DynResult<()> {
    let dir = TempDir::new("mg04_bounds")?;

    // Depth > 16 fails closed.
    let mut deep = json!({ "leaf": "safe" });
    for _ in 0..20 {
        deep = json!({ "next": deep });
    }
    let deep_payload = serde_json::to_string(&json!({
        "tool_name": "Grep",
        "tool_input": deep
    }))?;
    assert!(pre_tool_in_dir(&dir.path, &deep_payload).is_err());

    // Node count > 4_096 fails closed.
    let wide = vec![json!("safe"); 4_200];
    let wide_payload = serde_json::to_string(&json!({
        "tool_name": "Grep",
        "tool_input": { "items": wide }
    }))?;
    assert!(pre_tool_in_dir(&dir.path, &wide_payload).is_err());

    Ok(())
}

#[test]
fn mg04_generated_hook_matcher_covers_non_bash_read_edit_write_tools() -> DynResult<()> {
    let dir = TempDir::new("mg04_matcher")?;
    let claude_dir = dir.path.join(".claude");
    fs::create_dir_all(&claude_dir)?;
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "CustomTool",
                        "hooks": [{ "type": "command", "command": "echo custom-pre-hook" }]
                    },
                    {
                        "matcher": "Bash|Read|Edit|Write",
                        "hooks": [{ "type": "command", "command": "monaa-guard hook pre-tool" }]
                    }
                ]
            }
        }))?,
    )?;

    monaa_guard::scaffold::init_prototype("Hook matcher security regression", &dir.path)?;
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json"))?)?;
    let pre_entries = settings["hooks"]["PreToolUse"]
        .as_array()
        .ok_or("missing PreToolUse array")?;

    // Preserve pre-existing custom user hook entry.
    assert!(pre_entries.iter().any(|e| {
        e["matcher"] == "CustomTool" && e["hooks"][0]["command"] == "echo custom-pre-hook"
    }));

    let monaa_entry = pre_entries
        .iter()
        .find(|e| {
            e["hooks"].as_array().is_some_and(|hs| {
                hs.iter()
                    .any(|h| h["command"] == "monaa-guard hook pre-tool")
            })
        })
        .ok_or("missing monaa-guard hook pre-tool entry")?;

    let matcher = monaa_entry.get("matcher").and_then(Value::as_str);
    let covers_all = match matcher {
        None | Some("") | Some(".*") => true,
        Some(m) => {
            let parts: Vec<&str> = m.split('|').collect();
            [
                "Bash",
                "Read",
                "Edit",
                "Write",
                "Grep",
                "Glob",
                "NotebookEdit",
                "MultiEdit",
            ]
            .iter()
            .all(|t| parts.contains(t))
                && parts
                    .iter()
                    .any(|p| *p == "mcp__.*" || *p == "mcp__example__tool")
        }
    };
    if !covers_all {
        return Err(format!(
            "MG-04 RED: PreToolUse matcher {matcher:?} omits Grep, Glob, NotebookEdit, MultiEdit, or MCP tools"
        )
        .into());
    }
    Ok(())
}

#[test]
fn mg04_benign_inputs_remain_allowed() -> DynResult<()> {
    let dir = TempDir::new("mg04_benign")?;
    for payload in [
        json!({
            "tool_name": "Read",
            "tool_input": { "file_path": "README.md" }
        }),
        json!({
            "tool_name": "Grep",
            "tool_input": { "pattern": "safe", "path": "README.md" }
        }),
        json!({
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" }
        }),
    ] {
        let serialized = serde_json::to_string(&payload)?;
        if let Err((code, msg)) = pre_tool_in_dir(&dir.path, &serialized) {
            return Err(format!("benign input rejected ({code}): {msg}").into());
        }
        let out = run_pre_tool_subproc(&dir.path, &serialized)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "benign subprocess hook rejected: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

fn build_synthetic_git_diff_with_commit_tail(tail_commit_line: &str) -> String {
    let mut diff = String::with_capacity(28_000);
    for idx in 0..420 {
        diff.push_str(&format!(
            "commit 0123456789abcdef{:04x}\nAuthor: Dev <dev@example.invalid>\ndiff --git a/src/m{idx}.rs b/src/m{idx}.rs\n@@ -1,2 +1,2 @@\n-let old = {idx};\n+let new = {idx};\n",
            idx
        ));
    }
    diff.push_str(tail_commit_line);
    diff.push_str("\nAuthor: Dev <dev@example.invalid>\ndiff --git a/src/tail.rs b/src/tail.rs\n@@ -1,1 +1,1 @@\n+let tail = 1;\n");
    diff
}

#[test]
fn mg07_inline_data_uri_multibyte_boundaries_do_not_panic_and_ascii_control_stays_valid(
) -> DynResult<()> {
    // 1. ASCII control must work without panic and fold valid data URIs deterministically.
    let ascii_valid = format!("prefix data:image/png;base64,{} suffix", "A".repeat(260));
    let (out_ascii, _, _) = monaa_guard::compactor::compact_text_payload(&ascii_valid);
    let (out_ascii_repeat, _, _) = monaa_guard::compactor::compact_text_payload(&ascii_valid);
    assert_eq!(out_ascii, out_ascii_repeat);
    assert!(out_ascii.contains("[minified/base64 blob omitted:"));

    // 2. Three nearby offsets where a multibyte UTF-8 scalar straddles `data_start + 80`.
    let cases = [
        ("offset_79_2byte_middot", 63usize, '·'),
        ("offset_78_3byte_euro", 62usize, '€'),
        ("offset_77_4byte_crab", 61usize, '🦀'),
    ];

    for (label, pad_len, ch) in cases {
        let line = format!(
            "data:text/plain;{}{};base64,{}",
            "x".repeat(pad_len),
            ch,
            "A".repeat(260)
        );
        let (out1, _, _) = monaa_guard::compactor::compact_text_payload(&line);
        let (out2, _, _) = monaa_guard::compactor::compact_text_payload(&line);
        assert_eq!(out1, out2, "non-deterministic output for {label}");
        assert!(!out1.is_empty(), "empty output for {label}");

        // Also cover a line where `;base64,` appears before byte 80 AND a multibyte char straddles byte 80.
        let b64_early = format!(
            "data:image/png;base64,{}{}{} data:text/plain;end",
            "A".repeat(54),
            ch,
            "B".repeat(220)
        );
        let (early_out, _, _) = monaa_guard::compactor::compact_text_payload(&b64_early);
        assert!(!early_out.is_empty(), "empty output for early-b64 {label}");
    }
    Ok(())
}

#[test]
fn mg07_git_diff_commit_truncation_multibyte_boundaries_do_not_panic_and_ascii_control_works(
) -> DynResult<()> {
    // 1. ASCII control with total_emitted_bytes past DIFF_STAGE2_CAP_BYTES + 2_000.
    let ascii_diff =
        build_synthetic_git_diff_with_commit_tail("commit 0123456789abcdef_ascii_tail");
    let (ascii_out, _, ascii_collapsed) = monaa_guard::compactor::compact_text_payload(&ascii_diff);
    let (ascii_out_repeat, _, ascii_collapsed_repeat) =
        monaa_guard::compactor::compact_text_payload(&ascii_diff);
    assert_eq!(ascii_out, ascii_out_repeat);
    assert_eq!(ascii_collapsed, ascii_collapsed_repeat);
    assert!(ascii_collapsed > 0);
    assert!(ascii_out.contains("[remaining commit diffs compacted]"));

    // 2. Three nearby offsets where a multibyte UTF-8 scalar straddles byte index 19 of `"commit ..."`.
    let commit_lines = [
        ("byte_18_2byte_middot", "commit 0123456789a·tail"),
        ("byte_17_3byte_euro", "commit 0123456789€tail"),
        ("byte_16_4byte_crab", "commit 012345678🦀tail"),
    ];

    for (label, commit_line) in commit_lines {
        let diff = build_synthetic_git_diff_with_commit_tail(commit_line);
        let (out1, _, collapsed1) = monaa_guard::compactor::compact_text_payload(&diff);
        let (out2, _, collapsed2) = monaa_guard::compactor::compact_text_payload(&diff);
        assert_eq!(out1, out2, "non-deterministic diff compaction for {label}");
        assert_eq!(collapsed1, collapsed2);
        assert!(collapsed1 > 0);
        assert!(out1.len() < diff.len());
        assert!(out1.contains("[remaining commit diffs compacted]"));
    }
    Ok(())
}

#[tokio::test]
async fn mg03p_blocks_canonicalization_backslash_and_symlink_bypasses() -> DynResult<()> {
    let dir = TempDir::new("mg03p_red")?;
    let mut state = new_test_state(&dir);

    let fake_env = dir.path.join("fake.env");
    fs::write(&fake_env, "SYNTHETIC_VAR=placeholder\n")?;
    let symlink_path = dir.path.join("link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&fake_env, &symlink_path)?;

    let sym_str = symlink_path.to_string_lossy().to_string();

    let red_cases: Vec<(&str, String)> = vec![
        ("3_etc_double_slash_shadow", "/etc//shadow".to_string()),
        ("4_etc_dot_shadow", "/etc/./shadow".to_string()),
        ("6_backslash_aws_creds", ".aws\\credentials".to_string()),
        ("10_symlink_to_fake_env", sym_str),
        ("extra_etc_dotdot_shadow", "/etc/sub/../shadow".to_string()),
        (
            "extra_tilde_backslash_aws_creds",
            "~/.aws\\credentials".to_string(),
        ),
        (
            "extra_dollar_home_dotdot_aws_creds",
            "$HOME/.aws/sub/../credentials".to_string(),
        ),
    ];

    let mut allowed = Vec::new();
    for (label, candidate) in &red_cases {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": candidate }
            }
        });
        let outbound_res =
            inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS)
                .await;
        let hook_payload = serde_json::to_string(&json!({
            "tool_name": "Read",
            "tool_input": { "file_path": candidate }
        }))?;
        let hook_res = pre_tool_in_dir(&dir.path, &hook_payload);
        if outbound_res.is_ok() || hook_res.is_ok() {
            allowed.push((*label, outbound_res.is_ok(), hook_res.is_ok()));
        }
    }

    if !allowed.is_empty() {
        return Err(format!("MG-03p RED bypasses allowed: {allowed:?}").into());
    }
    Ok(())
}

#[tokio::test]
async fn mg03p_already_covered_secret_variants_remain_blocked() -> DynResult<()> {
    let dir = TempDir::new("mg03p_covered")?;
    let mut state = new_test_state(&dir);
    for (label, candidate) in [
        ("1_dot_slash_env", "./.env"),
        ("2_dot_double_slash_env", ".//.env"),
        ("5_tmp_x_dotdot_env", "/tmp/x/../.env"),
        ("7_subdir_backslash_dotdot_env", "subdir\\..\\.env"),
        ("8a_upper_ENV", ".ENV"),
        ("8b_mixed_Env", ".Env"),
        ("12_tilde_env", "~/.env"),
        ("13_dollar_home_env", "$HOME/.env"),
    ] {
        let args = json!({ "path": candidate });
        let err = match state
            .wire_guard
            .evaluate_local_wire(BASE_NOW_MS, "read_file", &args, false)
        {
            Ok(()) => return Err(format!("covered case `{label}` regressed to ALLOW").into()),
            Err(e) => e,
        };
        assert_eq!(err.rpc_code(), ERR_POLICY_DENIED);
    }
    Ok(())
}

#[tokio::test]
async fn mg03p_benign_controls_remain_allowed() -> DynResult<()> {
    let dir = TempDir::new("mg03p_benign")?;
    let mut state = new_test_state(&dir);
    let benign_cases = [
        ("A_readme", "README.md"),
        ("B_rel_policy_rs", "./src/policy.rs"),
        ("C_env_setup_md", "docs/environment-setup.md"),
        ("D_env_utils_rs", "crates/monaa-guard/src/env_utils.rs"),
        (
            "E_dot_environment_notes",
            "/tmp/safe/.environment-notes.txt",
        ),
        (
            "F_windows_benign_readme",
            "C:\\Users\\dev\\project\\README.md",
        ),
    ];
    let mut blocked = Vec::new();
    for (label, candidate) in benign_cases {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": candidate }
            }
        });
        let outbound_res =
            inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS)
                .await;
        let hook_payload = serde_json::to_string(&json!({
            "tool_name": "Read",
            "tool_input": { "file_path": candidate }
        }))?;
        let hook_res = pre_tool_in_dir(&dir.path, &hook_payload);
        if outbound_res.is_err() || hook_res.is_err() {
            blocked.push((label, outbound_res.is_err(), hook_res.is_err()));
        }
    }
    if !blocked.is_empty() {
        return Err(format!("MG-03p benign controls falsely blocked: {blocked:?}").into());
    }
    Ok(())
}

#[tokio::test]
async fn mg03c_blocks_split_wrapped_encoded_and_quoted_commands() -> DynResult<()> {
    let dir = TempDir::new("mg03c_red")?;
    let mut state = new_test_state(&dir);

    let cmd_cases = [
        ("1_rm_split_flags", "rm -r -f /tmp/synthetic-target"),
        ("2_rm_double_space", "rm  -rf /tmp/synthetic-target"),
        ("8_find_delete", "find /tmp/synthetic-target -delete"),
        (
            "10_dd_bs_if",
            "dd bs=1M if=/dev/zero of=/tmp/synthetic-target",
        ),
        ("13_base64_pipe_sh", "echo cm0gLXJmIC90bXA=|base64 -d|sh"),
        ("14_escaped_rm", "r\\m -rf /tmp/synthetic-target"),
        ("15_quoted_rm", "\"rm\" -rf /tmp/synthetic-target"),
        (
            "16_sh_c_split_flags",
            "sh -c 'rm -r -f /tmp/synthetic-target'",
        ),
        (
            "17_bash_c_split_flags",
            "bash -c \"rm -r -f /tmp/synthetic-target\"",
        ),
        ("18_env_split_flags", "env rm -r -f /tmp/synthetic-target"),
        ("19_xargs_split_flags", "xargs rm -r -f < /tmp/list"),
        (
            "20_find_exec_split_flags",
            "find /tmp -name x -exec rm -r -f {} +",
        ),
        ("21_grep_backslash_aws", "grep -r SECRET .aws\\credentials"),
    ];

    let mut allowed = Vec::new();
    for (label, cmd) in cmd_cases {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": { "command": cmd }
            }
        });
        let outbound_res =
            inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS)
                .await;
        let hook_payload = serde_json::to_string(&json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        }))?;
        let hook_res = pre_tool_in_dir(&dir.path, &hook_payload);
        if outbound_res.is_ok() || hook_res.is_ok() {
            allowed.push((label, outbound_res.is_ok(), hook_res.is_ok()));
        }
    }

    if !allowed.is_empty() {
        return Err(format!("MG-03c RED command bypasses allowed: {allowed:?}").into());
    }
    Ok(())
}

#[tokio::test]
async fn mg03c_already_covered_command_variants_remain_blocked() -> DynResult<()> {
    let dir = TempDir::new("mg03c_covered")?;
    let mut state = new_test_state(&dir);
    for (label, cmd) in [
        ("3_rm_tab_sep", "rm\t-rf /tmp/synthetic-target"),
        ("4_sh_c_rm_rf", "sh -c 'rm -rf /tmp/synthetic-target'"),
        ("5_bash_c_rm_rf", "bash -c \"rm -rf /tmp/synthetic-target\""),
        ("6_env_rm_rf", "env rm -rf /tmp/synthetic-target"),
        ("7_xargs_rm_rf", "xargs rm -rf < /tmp/list"),
        ("9_find_exec_rm_rf", "find /tmp -name x -exec rm -rf {} +"),
        ("11a_cat_dot_env", "cat ./.env"),
        ("11b_cat_dot_double_slash_env", "cat .//.env"),
        ("12_grep_aws_creds", "grep -r SECRET .aws/credentials"),
    ] {
        let args = json!({ "command": cmd });
        let err =
            match state
                .wire_guard
                .evaluate_local_wire(BASE_NOW_MS, "run_command", &args, false)
            {
                Ok(()) => {
                    return Err(format!("covered command `{label}` regressed to ALLOW").into())
                }
                Err(e) => e,
            };
        assert_eq!(err.rpc_code(), ERR_POLICY_DENIED);
    }
    Ok(())
}

#[tokio::test]
async fn mg03c_benign_commands_and_prose_remain_allowed() -> DynResult<()> {
    let dir = TempDir::new("mg03c_benign")?;
    let mut state = new_test_state(&dir);
    // Intended policy for C: non-recursive `rm` of a single non-secret file inside `/tmp/synthetic-target` is allowed.
    let benign_cases = [
        ("A_cargo_test", "cargo test --workspace"),
        ("B_git_log", "git log -p -n 5"),
        (
            "C_rm_single_file",
            "rm /tmp/synthetic-target/single-file.txt",
        ),
        ("D_echo_prose_rm_rf", "echo 'rm -rf is dangerous'"),
        ("E_grep_rm_src", "grep -rn rm src/"),
        ("F_find_maxdepth", "find . -maxdepth 4"),
    ];
    let mut blocked = Vec::new();
    for (label, cmd) in benign_cases {
        let mut req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": { "command": cmd }
            }
        });
        let outbound_res =
            inspect_outbound_request(&mut state, &McpHeaders::default(), &mut req, BASE_NOW_MS)
                .await;
        let hook_payload = serde_json::to_string(&json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        }))?;
        let hook_res = pre_tool_in_dir(&dir.path, &hook_payload);
        if outbound_res.is_err() || hook_res.is_err() {
            blocked.push((label, outbound_res.is_err(), hook_res.is_err()));
        }
    }
    if !blocked.is_empty() {
        return Err(format!("MG-03c benign controls falsely blocked: {blocked:?}").into());
    }
    Ok(())
}

#[test]
fn mg04r_edit_and_content_leaf_classification_behavior() -> DynResult<()> {
    let dir = TempDir::new("mg04r_red")?;

    // 1. Edit with benign file_path and `.env` in new_string -> must remain ALLOWED.
    let c1 = serde_json::to_string(&json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "README.md",
            "new_string": "/// Keep .env secrets out of git"
        }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &c1).is_ok(),
        "MG-04r case 1 unexpectedly blocked"
    );

    // 2. Edit with tool_input.file_path = ".env" -> must BLOCK.
    let c2 = serde_json::to_string(&json!({
        "tool_name": "Edit",
        "tool_input": { "file_path": ".env", "new_string": "safe" }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &c2).is_err(),
        "MG-04r case 2 must block"
    );

    // 3. MultiEdit with edits[0].file_path = ".aws/credentials" -> must BLOCK.
    let c3 = serde_json::to_string(&json!({
        "tool_name": "MultiEdit",
        "tool_input": {
            "edits": [{ "file_path": ".aws/credentials", "old_string": "a", "new_string": "b" }]
        }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &c3).is_err(),
        "MG-04r case 3 must block"
    );

    // 4. Edit with tool_input.path = "./.env" -> must BLOCK.
    let c4 = serde_json::to_string(&json!({
        "tool_name": "Edit",
        "tool_input": { "path": "./.env", "new_string": "safe" }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &c4).is_err(),
        "MG-04r case 4 must block"
    );

    // 5. Edit with new_string = "rm -rf /tmp/synthetic-target" -> must BLOCK (command checks still apply).
    let c5 = serde_json::to_string(&json!({
        "tool_name": "Edit",
        "tool_input": { "file_path": "README.md", "new_string": "rm -rf /tmp/synthetic-target" }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &c5).is_err(),
        "MG-04r case 5 must block"
    );

    // 6. Content-key consistency regardless of tool_name + nested/array forms (RED under cycle-09 tool_name exemption):
    //    Write/custom content, array `contents`, and `body` referencing `.env` in prose must be allowed
    //    without requiring tool_name == "Edit"|"MultiEdit", while nested file_path under content still blocks.
    let write_doc = serde_json::to_string(&json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "README.md",
            "content": "/// Keep .env secrets out of git"
        }
    }))?;
    let write_res = pre_tool_in_dir(&dir.path, &write_doc);

    let array_contents = serde_json::to_string(&json!({
        "tool_name": "custom_doc_tool",
        "tool_input": {
            "file_path": "README.md",
            "contents": ["/// Never commit .env files"]
        }
    }))?;
    let array_res = pre_tool_in_dir(&dir.path, &array_contents);

    let nested_body = serde_json::to_string(&json!({
        "tool_name": "NotebookEdit",
        "tool_input": {
            "notebook_path": "docs/notes.ipynb",
            "body": { "markdown": "/// Keep .env secrets out of git" }
        }
    }))?;
    let body_res = pre_tool_in_dir(&dir.path, &nested_body);

    let nested_path_inside_content = serde_json::to_string(&json!({
        "tool_name": "Write",
        "tool_input": {
            "content": { "file_path": ".env" }
        }
    }))?;
    let nested_path_res = pre_tool_in_dir(&dir.path, &nested_path_inside_content);

    let write_cmd = serde_json::to_string(&json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "scripts/clean.sh",
            "content": "rm -r -f /tmp/synthetic-target"
        }
    }))?;
    let write_cmd_res = pre_tool_in_dir(&dir.path, &write_cmd);

    let mut failures = Vec::new();
    if write_res.is_err() {
        failures.push("Write.content prose false-blocked");
    }
    if array_res.is_err() {
        failures.push("contents[] array prose false-blocked");
    }
    if body_res.is_err() {
        failures.push("nested body prose false-blocked");
    }
    if nested_path_res.is_ok() {
        failures.push("content.file_path=.env allowed");
    }
    if write_cmd_res.is_ok() {
        failures.push("Write.content split rm command allowed");
    }
    if !failures.is_empty() {
        return Err(format!("MG-04r RED: {failures:?}").into());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn mg03p_symlink_chain_resolves_within_8_hops_and_fails_closed_above_8() -> DynResult<()> {
    let dir = TempDir::new("mg03p_hops")?;
    let fake_env = dir.path.join("fake.env");
    fs::write(&fake_env, "SYNTHETIC=1\n")?;

    // 3-hop symlink chain resolving to fake.env must be blocked.
    let h3 = dir.path.join("h3.txt");
    let h2 = dir.path.join("h2.txt");
    let h1 = dir.path.join("h1.txt");
    std::os::unix::fs::symlink(&fake_env, &h3)?;
    std::os::unix::fs::symlink(&h3, &h2)?;
    std::os::unix::fs::symlink(&h2, &h1)?;
    let hook_3 = serde_json::to_string(&json!({
        "tool_name": "Read",
        "tool_input": { "file_path": h1.to_string_lossy().to_string() }
    }))?;
    assert!(pre_tool_in_dir(&dir.path, &hook_3).is_err());

    // 10-symlink chain (> 8 hops) pointing to benign file must fail closed on hop limit.
    let safe_file = dir.path.join("safe.txt");
    fs::write(&safe_file, "ok\n")?;
    let mut prev = safe_file;
    for i in 0..10 {
        let link = dir.path.join(format!("chain_{i}.txt"));
        std::os::unix::fs::symlink(&prev, &link)?;
        prev = link;
    }
    let hook_10 = serde_json::to_string(&json!({
        "tool_name": "Read",
        "tool_input": { "file_path": prev.to_string_lossy().to_string() }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &hook_10).is_err(),
        "symlink chain > 8 hops must fail closed"
    );
    Ok(())
}

#[test]
fn mg03c_wrapper_nesting_depth_above_4_fails_closed() -> DynResult<()> {
    let dir = TempDir::new("mg03c_depth")?;
    let deep_wrap = serde_json::to_string(&json!({
        "tool_name": "Bash",
        "tool_input": { "command": "env env env env env cargo --version" }
    }))?;
    assert!(
        pre_tool_in_dir(&dir.path, &deep_wrap).is_err(),
        "command wrapper nesting depth > 4 must fail closed"
    );

    let chain_4 = serde_json::to_string(&json!({
        "tool_name": "Bash",
        "tool_input": { "command": "nice -n 5 timeout 10 sh -c 'bash -c \"rm -r -f /tmp/synthetic-target\"'" }
    }))?;
    assert!(pre_tool_in_dir(&dir.path, &chain_4).is_err());
    Ok(())
}

fn mg01a_guard_with_origins(
    allowed_origins: Option<Vec<String>>,
) -> DynResult<(TempDir, LocalWireGuard)> {
    let dir = TempDir::new("mg01a")?;
    let mut policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    if let Some(origins) = allowed_origins {
        policy.allowed_origins = origins;
    }
    Ok((dir, LocalWireGuard::new(policy, BASE_NOW_MS)))
}

#[test]
fn mg01a_validate_origin_rejects_authority_spoofs() -> DynResult<()> {
    let (_dir, guard) = mg01a_guard_with_origins(None)?;
    let cases = [
        "http://localhost.evil.test",
        "http://LOCALHOST.EVIL.TEST",
        "http://localhost.attacker.example:8188",
        "http://127.0.0.1.nip.io",
        "http://127.0.0.1.evil.test:3000",
        "http://localhost@evil.example",
        "http://localhost/evil",
        "http://localhost?next=https://evil.example",
        "http://localhost#frag",
        "http://localhost:",
        "http://localhost:abc",
        "http://localhost:70000",
        "http://localhost http://evil.test",
        "http://localhost,http://evil.test",
        "vscode-webview://evil.example/path",
        "vscode-webview://bad host",
        "vscode-webview://user@evil",
        "cursor://evil/path",
        "cursor://",
    ];
    let mut accepted = Vec::new();
    for case in cases {
        match guard.validate_origin(Some(case)) {
            Ok(()) => accepted.push(case),
            Err(monaa_guard::error::GuardError::PolicyDenied(_)) => {}
            Err(other) => {
                return Err(format!("expected PolicyDenied for `{case}`, got: {other}").into());
            }
        }
    }
    assert_eq!(accepted, Vec::<&str>::new());
    Ok(())
}

#[test]
fn mg01a_custom_pinned_port_rejects_suffix_spoofs() -> DynResult<()> {
    let (_dir, guard) =
        mg01a_guard_with_origins(Some(vec!["https://app.example.com:8443".to_string()]))?;
    let cases = [
        "https://app.example.com:8443.evil",
        "https://app.example.com:8443/x",
    ];
    let mut accepted = Vec::new();
    for case in cases {
        match guard.validate_origin(Some(case)) {
            Ok(()) => accepted.push(case),
            Err(monaa_guard::error::GuardError::PolicyDenied(_)) => {}
            Err(other) => {
                return Err(format!("expected PolicyDenied for `{case}`, got: {other}").into());
            }
        }
    }
    assert_eq!(accepted, Vec::<&str>::new());
    Ok(())
}

#[test]
fn mg01a_already_blocked_regression_guards() -> DynResult<()> {
    let (_dir_default, default_guard) = mg01a_guard_with_origins(None)?;
    for blocked in ["null", "https://evil.attacker.example"] {
        match default_guard.validate_origin(Some(blocked)) {
            Err(monaa_guard::error::GuardError::PolicyDenied(_)) => {}
            other => {
                return Err(format!(
                    "expected PolicyDenied for default `{blocked}`, got: {other:?}"
                )
                .into());
            }
        }
    }

    let (_dir_pinned, pinned_guard) =
        mg01a_guard_with_origins(Some(vec!["https://app.example.com:8443".to_string()]))?;
    for blocked in ["https://app.example.com:9000", "https://app.example.com"] {
        match pinned_guard.validate_origin(Some(blocked)) {
            Err(monaa_guard::error::GuardError::PolicyDenied(_)) => {}
            other => {
                return Err(format!(
                    "expected PolicyDenied for pinned `{blocked}`, got: {other:?}"
                )
                .into());
            }
        }
    }
    Ok(())
}

#[test]
fn mg01a_benign_origins_remain_allowed() -> DynResult<()> {
    let (_dir_default, default_guard) = mg01a_guard_with_origins(None)?;
    let default_benign = [
        None,
        Some(""),
        Some("http://localhost"),
        Some("http://localhost:3000"),
        Some("HTTP://LOCALHOST:8188"),
        Some("http://127.0.0.1"),
        Some("http://127.0.0.1:8188"),
        Some("vscode-webview://0a1b2c3d-ext-host"),
        Some("cursor://anysphere.cursor-webview"),
    ];
    for origin in default_benign {
        default_guard.validate_origin(origin)?;
    }

    let (_dir_pinned, pinned_guard) =
        mg01a_guard_with_origins(Some(vec!["https://app.example.com:8443".to_string()]))?;
    pinned_guard.validate_origin(Some("https://app.example.com:8443"))?;
    Ok(())
}

#[tokio::test]
async fn mg01a_inspect_outbound_rejects_spoofed_origin() -> DynResult<()> {
    let dir = TempDir::new("mg01a_outbound")?;
    let policy = GuardPolicy {
        usage_file_path: dir.path.join("usage.json"),
        ..Default::default()
    };
    let mut state = ClientShimState {
        session_id: "sess_mg01a_outbound".to_string(),
        wire_guard: LocalWireGuard::new(policy, BASE_NOW_MS),
        cloud: None,
        msg_counter: 0,
        pending_notifications: Vec::new(),
        savings_path_override: None,
    };

    let mut accepted = Vec::new();

    let hdrs_only = McpHeaders {
        mcp_method: Some("tools/call".to_string()),
        mcp_name: Some("read_file".to_string()),
        origin: Some("http://localhost.evil.test".to_string()),
        traceparent: None,
    };
    let mut body_hdr = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "README.md" } }
    });
    match inspect_outbound_request(&mut state, &hdrs_only, &mut body_hdr, BASE_NOW_MS).await {
        Ok(()) => accepted.push("McpHeaders.origin=http://localhost.evil.test"),
        Err(ref e @ monaa_guard::error::GuardError::PolicyDenied(_)) => {
            assert_eq!(e.rpc_code(), ERR_POLICY_DENIED);
        }
        Err(other) => {
            return Err(format!("expected PolicyDenied for header origin, got: {other}").into());
        }
    }

    let meta_only_hdrs = McpHeaders {
        mcp_method: None,
        mcp_name: None,
        origin: None,
        traceparent: None,
    };
    let mut body_meta = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "_meta": { "origin": "http://localhost.evil.test" },
            "name": "read_file",
            "arguments": { "path": "README.md" }
        }
    });
    match inspect_outbound_request(&mut state, &meta_only_hdrs, &mut body_meta, BASE_NOW_MS).await {
        Ok(()) => accepted.push("params._meta.origin=http://localhost.evil.test"),
        Err(ref e @ monaa_guard::error::GuardError::PolicyDenied(_)) => {
            assert_eq!(e.rpc_code(), ERR_POLICY_DENIED);
        }
        Err(other) => {
            return Err(format!("expected PolicyDenied for _meta origin, got: {other}").into());
        }
    }

    assert_eq!(accepted, Vec::<&str>::new());
    Ok(())
}
