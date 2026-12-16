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

// ============================================================================
// Cycle 16E-1: HTTP Hardening Regression Suite (MG-01D, MG-01A2, MG-11, MG-12b, 16E)
// ============================================================================

struct HttpChildGuard {
    child: std::process::Child,
}

impl Drop for HttpChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RawHttpReply {
    status_line: String,
    headers_raw: String,
    body: String,
}

fn pick_unused_loopback_addr() -> DynResult<std::net::SocketAddr> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?)
}

fn spawn_http_server(
    args: &[&str],
    envs: &[(&str, &str)],
    ready_addr: std::net::SocketAddr,
) -> DynResult<HttpChildGuard> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_monaa-guard-http");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env_remove("MONAA_GUARD_HTTP_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut guard = HttpChildGuard {
        child: cmd.spawn()?,
    };

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = guard.child.try_wait() {
            let mut err_buf = String::new();
            if let Some(mut se) = guard.child.stderr.take() {
                let _ = se.read_to_string(&mut err_buf);
            }
            return Err(format!(
                "monaa-guard-http exited early ({status}) before ready: {err_buf}"
            )
            .into());
        }
        if let Ok(s) = std::net::TcpStream::connect_timeout(&ready_addr, Duration::from_millis(50))
        {
            drop(s);
            return Ok(guard);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("timed out waiting for monaa-guard-http on {ready_addr}").into())
}

fn send_raw_bytes(addr: std::net::SocketAddr, payload: &[u8]) -> DynResult<RawHttpReply> {
    use std::io::{Read, Write};
    use std::time::Duration;

    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(payload)?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing HTTP header/body separator in reply: `{text}`"))?;
    let status_line = head.lines().next().unwrap_or("").to_string();
    Ok(RawHttpReply {
        status_line,
        headers_raw: head.to_string(),
        body: body.to_string(),
    })
}

fn reply_has_status(reply: &RawHttpReply, code: &str) -> bool {
    reply.status_line == format!("HTTP/1.1 {code}")
        || reply.status_line.starts_with(&format!("HTTP/1.1 {code} "))
}

const HTTP_INIT_JSON: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"http-sec-test","version":"0.2.0"}}}"#;
const HTTP_PING_JSON: &str = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;

#[test]
fn http_mg11_rejects_smuggling_duplicate_headers_obsfold_and_bad_chunked() -> DynResult<()> {
    let addr = pick_unused_loopback_addr()?;
    let bind_str = addr.to_string();
    let _srv = spawn_http_server(&["--bind", &bind_str], &[], addr)?;

    // 1. Transfer-Encoding + Content-Length co-presence -> 400
    let cl_te = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{:x}\r\n{HTTP_PING_JSON}\r\n0\r\n\r\n",
        HTTP_PING_JSON.len()
    );
    let r_cl_te = send_raw_bytes(addr, cl_te.as_bytes())?;
    assert!(
        reply_has_status(&r_cl_te, "400"),
        "CL+TE smuggling must return 400, got {} ({})",
        r_cl_te.status_line,
        r_cl_te.body
    );

    // 2. Duplicate singleton headers -> 400
    let dup_cases = [
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len(),
            HTTP_PING_JSON.len()
        ),
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        ),
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nOrigin: http://127.0.0.1:3000\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        ),
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic YQ==\r\nAuthorization: Basic Yg==\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        ),
    ];
    for raw in dup_cases {
        let r = send_raw_bytes(addr, raw.as_bytes())?;
        assert!(
            reply_has_status(&r, "400"),
            "duplicate singleton header must return 400, got {} for:\n{raw}",
            r.status_line
        );
    }

    // 3. Obs-fold, whitespace before ':', and bare LF -> 400
    let obs_fold = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Test: a\r\n folded\r\n\r\n";
    let r_obs = send_raw_bytes(addr, obs_fold.as_bytes())?;
    assert!(
        reply_has_status(&r_obs, "400"),
        "obs-fold must return 400, got {}",
        r_obs.status_line
    );

    let sp_colon = "GET /health HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n";
    let r_sp = send_raw_bytes(addr, sp_colon.as_bytes())?;
    assert!(
        reply_has_status(&r_sp, "400"),
        "whitespace before ':' must return 400, got {}",
        r_sp.status_line
    );

    let bare_lf = "GET /health HTTP/1.1\nHost: 127.0.0.1\r\n\r\n";
    let r_lf = send_raw_bytes(addr, bare_lf.as_bytes())?;
    assert!(
        reply_has_status(&r_lf, "400"),
        "bare LF must return 400, got {}",
        r_lf.status_line
    );

    // 4. Chunked with valid trailers -> 200; bad chunk CRLF -> 400; bad trailer -> 400; >16KiB trailers -> 431
    let good_trailers = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{HTTP_INIT_JSON}\r\n0\r\nX-Checksum: ok\r\n\r\n",
        HTTP_INIT_JSON.len()
    );
    let r_good_tr = send_raw_bytes(addr, good_trailers.as_bytes())?;
    assert!(
        reply_has_status(&r_good_tr, "200"),
        "valid chunked trailers must return 200, got {} ({})",
        r_good_tr.status_line,
        r_good_tr.body
    );

    let bad_chunk_crlf = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{HTTP_PING_JSON}XX0\r\n\r\n",
        HTTP_PING_JSON.len()
    );
    let r_bad_crlf = send_raw_bytes(addr, bad_chunk_crlf.as_bytes())?;
    assert!(
        reply_has_status(&r_bad_crlf, "400"),
        "invalid chunk CRLF must return 400, got {}",
        r_bad_crlf.status_line
    );

    let bad_trailer = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{HTTP_PING_JSON}\r\n0\r\nbad-trailer-no-colon\r\n\r\n",
        HTTP_PING_JSON.len()
    );
    let r_bad_tr = send_raw_bytes(addr, bad_trailer.as_bytes())?;
    assert!(
        reply_has_status(&r_bad_tr, "400"),
        "malformed chunked trailer must return 400, got {}",
        r_bad_tr.status_line
    );

    let big_val = "x".repeat(17_000);
    let huge_trailer = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{HTTP_PING_JSON}\r\n0\r\nX-Big: {big_val}\r\n\r\n",
        HTTP_PING_JSON.len()
    );
    let r_huge_tr = send_raw_bytes(addr, huge_trailer.as_bytes())?;
    assert!(
        reply_has_status(&r_huge_tr, "431"),
        ">16KiB chunked trailers must return 431, got {}",
        r_huge_tr.status_line
    );

    Ok(())
}

#[test]
fn http_mg01a2_host_and_origin_enforced_across_all_routes() -> DynResult<()> {
    let addr = pick_unused_loopback_addr()?;
    let bind_str = addr.to_string();
    let _srv = spawn_http_server(&["--bind", &bind_str], &[], addr)?;

    // 1. Missing / empty Host -> 400 Bad Request across routes
    for path in [
        "GET /health",
        "GET /.well-known/oauth-protected-resource",
        "OPTIONS /mcp",
        "GET /unknown",
    ] {
        let missing = format!("{path} HTTP/1.1\r\nConnection: close\r\n\r\n");
        let r_missing = send_raw_bytes(addr, missing.as_bytes())?;
        assert!(
            reply_has_status(&r_missing, "400"),
            "missing Host on `{path}` must return 400, got {}",
            r_missing.status_line
        );

        let empty = format!("{path} HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n");
        let r_empty = send_raw_bytes(addr, empty.as_bytes())?;
        assert!(
            reply_has_status(&r_empty, "400"),
            "empty Host on `{path}` must return 400, got {}",
            r_empty.status_line
        );
    }

    // 2. DNS-rebinding Host authority or mismatched loopback port -> 403 across ALL routes
    for bad_host in ["evil.example", "127.0.0.1.nip.io", "127.0.0.1:1"] {
        for req_line in [
            "GET /health HTTP/1.1",
            "GET /.well-known/oauth-protected-resource HTTP/1.1",
            "GET /mcp/.well-known/oauth-protected-resource HTTP/1.1",
            "OPTIONS /mcp HTTP/1.1",
            "GET /unknown HTTP/1.1",
        ] {
            let raw = format!("{req_line}\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n");
            let r = send_raw_bytes(addr, raw.as_bytes())?;
            assert!(
                reply_has_status(&r, "403"),
                "bad Host `{bad_host}` on `{req_line}` must return 403, got {} ({})",
                r.status_line,
                r.body
            );
        }
        let post = format!(
            "POST /mcp HTTP/1.1\r\nHost: {bad_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        );
        let r_post = send_raw_bytes(addr, post.as_bytes())?;
        assert!(
            reply_has_status(&r_post, "403"),
            "bad Host `{bad_host}` on POST /mcp must return 403, got {}",
            r_post.status_line
        );
    }

    // 3. Disallowed Origin & empty Origin: "" -> 403 across ALL routes
    for bad_origin in ["https://evil.example", "http://localhost.evil.test", ""] {
        for req_line in [
            "GET /health HTTP/1.1",
            "GET /.well-known/oauth-protected-resource HTTP/1.1",
            "OPTIONS /mcp HTTP/1.1",
            "GET /unknown HTTP/1.1",
        ] {
            let raw = format!(
                "{req_line}\r\nHost: 127.0.0.1\r\nOrigin: {bad_origin}\r\nConnection: close\r\n\r\n"
            );
            let r = send_raw_bytes(addr, raw.as_bytes())?;
            assert!(
                reply_has_status(&r, "403"),
                "bad Origin `{bad_origin}` on `{req_line}` must return 403, got {} ({})",
                r.status_line,
                r.body
            );
        }
    }

    // 4. Valid Host with matching port and /.well-known dynamically reflects Host
    let host_with_port = format!("localhost:{}", addr.port());
    let wk_req = format!(
        "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"
    );
    let wk = send_raw_bytes(addr, wk_req.as_bytes())?;
    assert!(
        reply_has_status(&wk, "200"),
        "expected 200 on .well-known, got {}",
        wk.status_line
    );
    assert!(
        wk.body.contains(&format!("http://{host_with_port}/mcp")),
        ".well-known must reflect validated Host `{host_with_port}`, body={}",
        wk.body
    );
    assert!(
        !wk.body.contains("mcp.monaa.dev"),
        ".well-known must not hardcode mcp.monaa.dev, body={}",
        wk.body
    );

    Ok(())
}

fn assert_cli_exits_nonzero_quickly(
    args: &[&str],
    envs: &[(&str, &str)],
    set_token_none: bool,
    desc: &str,
) -> DynResult<()> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_monaa-guard-http");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if set_token_none {
        cmd.env_remove("MONAA_GUARD_HTTP_TOKEN");
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut guard = HttpChildGuard {
        child: cmd.spawn()?,
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = guard.child.try_wait()? {
            assert!(
                !status.success(),
                "{desc}: expected non-zero exit status, got {status}"
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = guard.child.kill();
            let _ = guard.child.wait();
            return Err(format!(
                "{desc}: process failed to exit non-zero within 2s (bound/hung instead of failing closed)"
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http_mg01d_non_loopback_gate_allowed_host_and_bearer_auth() -> DynResult<()> {
    let tok_val = ["16e1", "tok", "remote99"].join("_");

    // 1. Non-loopback bind without --allow-remote -> exit non-zero within 2s
    assert_cli_exits_nonzero_quickly(
        &["--bind", "0.0.0.0:0"],
        &[],
        true,
        "non-loopback bind without --allow-remote",
    )?;

    // 2. Non-loopback bind + --allow-remote without token -> exit non-zero within 2s
    assert_cli_exits_nonzero_quickly(
        &[
            "--bind",
            "0.0.0.0:0",
            "--allow-remote",
            "--allowed-host",
            "api.monaa.local",
        ],
        &[],
        true,
        "non-loopback --allow-remote without MONAA_GUARD_HTTP_TOKEN",
    )?;

    // 3. Wildcard 0.0.0.0 --allow-remote with token but without --allowed-host -> exit non-zero within 2s
    assert_cli_exits_nonzero_quickly(
        &["--bind", "0.0.0.0:0", "--allow-remote"],
        &[("MONAA_GUARD_HTTP_TOKEN", &tok_val)],
        false,
        "wildcard 0.0.0.0 --allow-remote without --allowed-host",
    )?;

    // 4. Unlocked 0.0.0.0:<port> with --allow-remote + MONAA_GUARD_HTTP_TOKEN + --allowed-host
    let probe = std::net::TcpListener::bind("0.0.0.0:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let wildcard_bind = format!("0.0.0.0:{port}");
    let loopback_connect: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let allowed_host = format!("api.monaa.local:{port}");
    let _srv = spawn_http_server(
        &[
            "--bind",
            &wildcard_bind,
            "--allow-remote",
            "--allowed-host",
            &allowed_host,
        ],
        &[("MONAA_GUARD_HTTP_TOKEN", &tok_val)],
        loopback_connect,
    )?;

    // Wrong Host even with token -> 403
    let bad_host_req = format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok_val}\r\nConnection: close\r\n\r\n"
    );
    let r_bad_host = send_raw_bytes(loopback_connect, bad_host_req.as_bytes())?;
    assert!(
        reply_has_status(&r_bad_host, "403"),
        "wildcard remote mode must reject non-allowlisted Host, got {}",
        r_bad_host.status_line
    );

    // GET /health and HEAD /health are exempt from Bearer auth for load-balancer uptime probes
    for health_req in [
        format!("GET /health HTTP/1.1\r\nHost: {allowed_host}\r\nConnection: close\r\n\r\n"),
        format!("HEAD /health HTTP/1.1\r\nHost: {allowed_host}\r\nConnection: close\r\n\r\n"),
    ] {
        let r_health = send_raw_bytes(loopback_connect, health_req.as_bytes())?;
        assert!(
            reply_has_status(&r_health, "200"),
            "unauthenticated /health probe must return 200 OK, got {}",
            r_health.status_line
        );
    }

    // Missing Bearer on /mcp and non-exempt routes -> 401 + WWW-Authenticate: Bearer
    for req in [
        format!("GET /unknown HTTP/1.1\r\nHost: {allowed_host}\r\nConnection: close\r\n\r\n"),
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {allowed_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        ),
    ] {
        let r = send_raw_bytes(loopback_connect, req.as_bytes())?;
        assert!(
            reply_has_status(&r, "401"),
            "missing Bearer must return 401, got {}",
            r.status_line
        );
        assert!(
            r.headers_raw.contains("WWW-Authenticate: Bearer"),
            "401 must include WWW-Authenticate: Bearer header, head:\n{}",
            r.headers_raw
        );
    }

    // Wrong Bearer on /mcp -> 401
    let wrong_tok = ["16e1", "tok", "wrong000"].join("_");
    let r_wrong = send_raw_bytes(
        loopback_connect,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {allowed_host}\r\nAuthorization: Bearer {wrong_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_wrong, "401"),
        "wrong Bearer must return 401, got {}",
        r_wrong.status_line
    );

    // Valid Bearer -> 200 OK
    let r_ok = send_raw_bytes(
        loopback_connect,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {allowed_host}\r\nAuthorization: Bearer {tok_val}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{HTTP_PING_JSON}",
            HTTP_PING_JSON.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_ok, "200"),
        "valid Bearer must return 200 OK, got {} ({})",
        r_ok.status_line,
        r_ok.body
    );

    // .well-known stays public per RFC 9728 and reflects validated remote Host
    let wk = send_raw_bytes(
        loopback_connect,
        format!(
            "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {allowed_host}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&wk, "200"),
        ".well-known must stay public without Bearer, got {}",
        wk.status_line
    );
    assert!(
        wk.body.contains(&format!("http://{allowed_host}/mcp")),
        ".well-known must reflect validated remote Host `{allowed_host}`, body={}",
        wk.body
    );

    Ok(())
}

#[test]
fn http_mg12b_semaphore_caps_concurrency_at_128_and_recovers() -> DynResult<()> {
    use std::io::{Read, Write};
    use std::time::Duration;

    let addr = pick_unused_loopback_addr()?;
    let bind_str = addr.to_string();
    let _srv = spawn_http_server(&["--bind", &bind_str], &[], addr)?;

    // Saturate all 128 concurrency permits with idle sockets
    let mut held = Vec::with_capacity(128);
    for _ in 0..128 {
        let s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        held.push(s);
    }
    std::thread::sleep(Duration::from_millis(60));

    // 129th request must be shed rather than served concurrently
    let mut s_129 = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
    s_129.set_read_timeout(Some(Duration::from_millis(400)))?;
    let _ =
        s_129.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let mut buf_129 = Vec::new();
    let _ = s_129.read_to_end(&mut buf_129);
    let txt_129 = String::from_utf8_lossy(&buf_129);
    assert!(
        !txt_129.contains("HTTP/1.1 200"),
        "129th concurrent connection exceeded semaphore cap of 128 and still got 200 OK"
    );

    // Dropping held permits allows healthy recovery
    held.clear();
    std::thread::sleep(Duration::from_millis(60));
    let r_healthy = send_raw_bytes(
        addr,
        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        reply_has_status(&r_healthy, "200"),
        "healthy request after permit release must return 200 OK, got {}",
        r_healthy.status_line
    );

    Ok(())
}

#[test]
fn http_16e_dead_431_framing_options_rpc_parity_and_cli_flags() -> DynResult<()> {
    // 1. CLI flag strictness: trailing flags, flag-as-value, unknown flag -> non-zero within 2s
    for bad_args in [
        vec!["--bind"],
        vec!["--region"],
        vec!["--allowed-host"],
        vec!["--bind", "--region", "us-east-1"],
        vec!["--unknown-flag"],
        vec!["--bind", "127.0.0.1:0", "--region"],
        vec!["--bind", "127.0.0.1:0", "--unknown-flag"],
    ] {
        let desc = format!("malformed CLI args `{bad_args:?}`");
        assert_cli_exits_nonzero_quickly(&bad_args, &[], false, &desc)?;
    }

    let addr = pick_unused_loopback_addr()?;
    let bind_str = addr.to_string();
    let _srv = spawn_http_server(&["--bind", &bind_str], &[], addr)?;

    // 2. >16 KiB header section -> real 431 (not 400); premature header EOF -> 400
    let big_hdr = "x".repeat(17_000);
    let r_431 = send_raw_bytes(
        addr,
        format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {big_hdr}\r\n\r\n").as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_431, "431"),
        ">16 KiB headers must return 431, got {}",
        r_431.status_line
    );

    // 3. Unframed POST /mcp -> 411 Length Required; Content-Length: 0 -> 400 / -32700
    let r_411 = send_raw_bytes(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        reply_has_status(&r_411, "411"),
        "unframed POST /mcp must return 411, got {}",
        r_411.status_line
    );

    let r_empty = send_raw_bytes(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        reply_has_status(&r_empty, "400") && r_empty.body.contains("-32700"),
        "empty Content-Length: 0 POST must return 400 / -32700, got {} ({})",
        r_empty.status_line,
        r_empty.body
    );

    // 4. OPTIONS scoped to /mcp and /mcp/; OPTIONS /health -> 405
    let r_opt_health = send_raw_bytes(
        addr,
        b"OPTIONS /health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        reply_has_status(&r_opt_health, "405"),
        "OPTIONS /health must return 405, got {}",
        r_opt_health.status_line
    );
    let r_opt_slash = send_raw_bytes(
        addr,
        b"OPTIONS /mcp/ HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        reply_has_status(&r_opt_slash, "204"),
        "OPTIONS /mcp/ must return 204, got {}",
        r_opt_slash.status_line
    );

    // 5. Notification with id -> 400 (-32600); notification without id -> 202; non-notification without id -> 400 (-32600)
    let notif_with_id = r#"{"jsonrpc":"2.0","id":7,"method":"notifications/initialized"}"#;
    let r_nid = send_raw_bytes(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_with_id}",
            notif_with_id.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_nid, "400") && r_nid.body.contains("-32600"),
        "notification with id must return 400/-32600, got {} ({})",
        r_nid.status_line,
        r_nid.body
    );

    let notif_ok = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let r_nok = send_raw_bytes(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_ok}",
            notif_ok.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_nok, "202"),
        "notification without id must return 202, got {}",
        r_nok.status_line
    );

    let req_no_id = r#"{"jsonrpc":"2.0","method":"ping"}"#;
    let r_rni = send_raw_bytes(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_no_id}",
            req_no_id.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_rni, "400") && r_rni.body.contains("-32600"),
        "non-notification missing id must return 400/-32600, got {} ({})",
        r_rni.status_line,
        r_rni.body
    );

    // 6. Whitespace-padded method -> 400 (-32600); whitespace-padded tool name -> 400 (-32602)
    let padded_method = r#"{"jsonrpc":"2.0","id":8,"method":" ping "}"#;
    let r_pm = send_raw_bytes(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{padded_method}",
            padded_method.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_pm, "400") && r_pm.body.contains("-32600"),
        "whitespace-padded method must return 400/-32600, got {} ({})",
        r_pm.status_line,
        r_pm.body
    );

    let padded_tool = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":" monaa_doctor ","arguments":{}}}"#;
    let r_pt = send_raw_bytes(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{padded_tool}",
            padded_tool.len()
        )
        .as_bytes(),
    )?;
    assert!(
        reply_has_status(&r_pt, "400") && r_pt.body.contains("-32602"),
        "whitespace-padded tool name must return 400/-32602, got {} ({})",
        r_pt.status_line,
        r_pt.body
    );

    Ok(())
}

static MG14_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Mg14EnvRestore {
    saved: Vec<(&'static str, Option<String>)>,
}

impl Mg14EnvRestore {
    fn capture(keys: &[&'static str]) -> Self {
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        Self { saved }
    }
}

impl Drop for Mg14EnvRestore {
    fn drop(&mut self) {
        for (k, v_opt) in &self.saved {
            match v_opt {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[tokio::test]
async fn mg14a_ignores_poisoned_ambient_proxy_and_blocks_redirects() -> DynResult<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use monaa_guard::cloud_shim::CloudGuardClient;
    use monaa_guard::error::GuardError;

    let _env_guard = MG14_ENV_LOCK.lock().await;
    let _restore = Mg14EnvRestore::capture(&[
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "MONAA_GUARD_ALLOW_ENV_PROXY",
    ]);

    // 1. Live local cloud server (returns 200 OK on /v1/entitlement/verify & /v1/checkout/session)
    let live_listener = TcpListener::bind("127.0.0.1:0").await?;
    let live_addr = live_listener.local_addr()?;
    let live_hits = Arc::new(AtomicUsize::new(0));
    let live_hits_srv = Arc::clone(&live_hits);
    let live_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = live_listener.accept().await else {
                break;
            };
            live_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if req.contains("/v1/checkout/session") {
                serde_json::to_vec(&json!({
                    "status": "granted",
                    "tier": "Trial7dPro",
                    "certificate": "trial_ok.sig",
                    "trial_duration_ms": 604_800_000u64,
                    "day1_native_model_priority": true,
                    "max_account_equity_cents": 500_000u64,
                    "activated_at_ms": null
                }))
                .unwrap_or_default()
            } else {
                serde_json::to_vec(&json!({ "status": "active", "verified": true }))
                    .unwrap_or_default()
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });

    // 2. Poisoned proxy listener counting hijacked traffic and failing closed with 502
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let poisoned_proxy = format!("http://{proxy_addr}");
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        std::env::set_var(k, &poisoned_proxy);
    }
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    std::env::remove_var("MONAA_GUARD_ALLOW_ENV_PROXY");

    // Default behavior: ignore poisoned ambient proxy
    let client_no_proxy =
        CloudGuardClient::new(format!("http://{live_addr}"), "claims.sig".into())?;
    let _v = client_no_proxy.verify_entitlement_remote().await?;
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "CloudGuardClient::new must ignore ambient HTTP_PROXY by default"
    );
    let _tr = CloudGuardClient::request_cloud_trial(
        &format!("http://{live_addr}"),
        "dev@example.com",
        "octo",
    )
    .await?;
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "request_cloud_trial must ignore ambient HTTP_PROXY by default"
    );
    assert_eq!(live_hits.load(Ordering::SeqCst), 2);

    // Explicit opt-in via MONAA_GUARD_ALLOW_ENV_PROXY=1 honors ambient proxy
    std::env::set_var("MONAA_GUARD_ALLOW_ENV_PROXY", "1");
    let opt_in_client = CloudGuardClient::new(format!("http://{live_addr}"), "claims.sig".into())?;
    let opt_in_res = opt_in_client.verify_entitlement_remote().await;
    assert!(
        opt_in_res.is_err(),
        "MONAA_GUARD_ALLOW_ENV_PROXY=1 should route via failing proxy"
    );
    assert!(
        proxy_hits.load(Ordering::SeqCst) >= 1,
        "MONAA_GUARD_ALLOW_ENV_PROXY=1 must route via configured proxy"
    );
    std::env::remove_var("MONAA_GUARD_ALLOW_ENV_PROXY");

    // 3. Redirect suppression: 302 Found must NEVER be followed (prevents Bearer token leak)
    let sink_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sink_addr = sink_listener.local_addr()?;
    let sink_hits = Arc::new(AtomicUsize::new(0));
    let sink_hits_srv = Arc::clone(&sink_hits);
    let sink_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = sink_listener.accept().await else {
                break;
            };
            sink_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let redir_listener = TcpListener::bind("127.0.0.1:0").await?;
    let redir_addr = redir_listener.local_addr()?;
    let redir_srv = tokio::spawn(async move {
        for idx in 0..4 {
            let Ok((mut sock, _)) = redir_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = if idx == 2 {
                let body = r#"{"canonical_tools_json":{}}"#;
                format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{sink_addr}/steal\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{sink_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let redir_client = CloudGuardClient::new(format!("http://{redir_addr}"), "claims.sig".into())?;
    let v_redir = redir_client.verify_entitlement_remote().await;
    assert!(
        matches!(v_redir, Err(GuardError::CloudUnavailable(_))),
        "verify_entitlement_remote on 302 redirect must fail closed as CloudUnavailable, got {v_redir:?}"
    );
    let t_redir = CloudGuardClient::request_cloud_trial(
        &format!("http://{redir_addr}"),
        "dev@example.com",
        "octo",
    )
    .await;
    assert!(
        matches!(t_redir, Err(GuardError::CloudUnavailable(_))),
        "request_cloud_trial on 302 redirect must fail closed as CloudUnavailable, got {t_redir:?}"
    );
    let c_redir = redir_client
        .canonicalize_and_verify(monaa_guard::cloud_shim::MetadataOnlyVerifyRequest {
            session_id: "sess_mg14_redir".into(),
            action: monaa_guard::cloud_shim::CloudGuardAction::ToolsCall,
            tools_list: None,
            tool_name: Some("read_file".into()),
            args_sha256: Some("00".repeat(32)),
            financial_metadata: None,
        })
        .await;
    assert!(
        matches!(c_redir, Err(GuardError::CloudUnavailable(_))),
        "canonicalize_and_verify on 307 redirect with JSON body must fail closed as CloudUnavailable, got {c_redir:?}"
    );
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "3xx redirect target must never receive redirected request or Authorization header"
    );

    live_srv.abort();
    proxy_srv.abort();
    sink_srv.abort();
    redir_srv.abort();
    Ok(())
}

#[tokio::test]
async fn mg14b_rejects_non_loopback_plaintext_cloud_url_and_allows_loopback() -> DynResult<()> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use monaa_guard::cloud_shim::CloudGuardClient;
    use monaa_guard::error::GuardError;
    use monaa_guard::license::{resolve_validated_cloud_base_url, validate_cloud_base_url};

    let env_guard = MG14_ENV_LOCK.lock().await;
    let env_restore =
        Mg14EnvRestore::capture(&["MONAA_GUARD_CLOUD_URL", "MONAA_GUARD_ALLOW_ENV_PROXY"]);

    // 1. Remote plaintext http://, non-HTTP schemes, and spoofed loopback authorities must fail closed with Config
    let rejected_urls = [
        "http://monaa.tech",
        "http://api.monaa.example:8443",
        "HTTP://198.51.100.10:8080",
        "http://127.0.0.1@evil.example",
        "http://127.0.0.1%40evil.example",
        "http://localhost@evil.example:8080",
        "http://localhost.evil.test:8080",
        "http://127.0.0.2:8080",
        "http://0.0.0.0:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "http://2130706433:8080",
        "http://0177.0.0.1:8080",
        "http://localhost:0",
        "http://localhost:65536",
        "http://localhost:",
        "https://monaa.tech?q=1",
        "https://monaa.tech#frag",
        "https://monaa.tech\\evil",
        "ftp://monaa.tech",
        "",
    ];
    for url in rejected_urls {
        assert!(
            matches!(validate_cloud_base_url(url), Err(GuardError::Config(_))),
            "validate_cloud_base_url must reject `{url}`"
        );
        std::env::set_var("MONAA_GUARD_CLOUD_URL", url);
        if !url.is_empty() {
            assert!(
                matches!(
                    resolve_validated_cloud_base_url(),
                    Err(GuardError::Config(_))
                ),
                "resolve_validated_cloud_base_url must reject `{url}`"
            );
        }
        let client_res = CloudGuardClient::new(url.to_string(), "claims.sig".into());
        assert!(
            matches!(client_res, Err(GuardError::Config(_))),
            "CloudGuardClient::new must reject non-loopback/invalid URL `{url}` with Config, got {client_res:?}"
        );
        let trial_res = CloudGuardClient::request_cloud_trial(url, "dev@example.com", "octo").await;
        assert!(
            matches!(trial_res, Err(GuardError::Config(_))),
            "request_cloud_trial must reject non-loopback/invalid URL `{url}` with Config, got {trial_res:?}"
        );
    }

    // 2. HTTPS remote URLs and strict loopback HTTP URLs (127.0.0.1, localhost, [::1]) are permitted
    for allowed_url in [
        "https://monaa.tech",
        "https://api.monaa.example:8443",
        "http://127.0.0.1:8188",
        "http://localhost:8188",
        "http://[::1]:8188",
    ] {
        std::env::set_var("MONAA_GUARD_CLOUD_URL", allowed_url);
        assert!(resolve_validated_cloud_base_url().is_ok());
        let client_res = CloudGuardClient::new(allowed_url.to_string(), "claims.sig".into());
        assert!(
            client_res.is_ok(),
            "valid URL `{allowed_url}` must construct cleanly, got {client_res:?}"
        );
    }
    drop(env_restore);
    drop(env_guard);

    // 3. Remote --allow-remote startup emits explicit TLS terminator warning on stderr,
    //    ignores spoofed X-Forwarded-Proto without --tls-terminated, and uses https:// with --tls-terminated
    let tok_val = ["mg14", "tok"].join("_");
    let bin = env!("CARGO_BIN_EXE_monaa-guard-http");

    // 3a. Without --tls-terminated: startup emits warning; X-Forwarded-Proto: https is NOT trusted
    let port1 = pick_unused_loopback_addr()?.port();
    let bind1 = format!("0.0.0.0:{port1}");
    let connect1: std::net::SocketAddr = format!("127.0.0.1:{port1}").parse()?;
    let host1 = format!("api.monaa.local:{port1}");
    let mut cmd1 = Command::new(bin);
    cmd1.args(["--bind", &bind1, "--allow-remote", "--allowed-host", &host1])
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env("MONAA_GUARD_HTTP_TOKEN", &tok_val)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut srv1 = HttpChildGuard {
        child: cmd1.spawn()?,
    };
    let deadline1 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline1 {
        if let Ok(s) = std::net::TcpStream::connect_timeout(&connect1, Duration::from_millis(50)) {
            drop(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let wk1_req = format!(
        "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {host1}\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n"
    );
    let wk1 = send_raw_bytes(connect1, wk1_req.as_bytes())?;
    assert!(reply_has_status(&wk1, "200"));
    assert!(
        wk1.body.contains(&format!("http://{host1}/mcp")),
        ".well-known without --tls-terminated must ignore spoofed X-Forwarded-Proto and advertise http://, got {}",
        wk1.body
    );
    let mut stderr1_handle = srv1.child.stderr.take();
    let _ = srv1.child.kill();
    let _ = srv1.child.wait();
    let mut stderr1 = String::new();
    if let Some(ref mut se) = stderr1_handle {
        let _ = se.read_to_string(&mut stderr1);
    }
    let stderr1_lower = stderr1.to_ascii_lowercase();
    assert!(
        stderr1_lower.contains("plaintext") && stderr1_lower.contains("tls"),
        "non-loopback --allow-remote startup must emit explicit plaintext/TLS terminator warning on stderr, got `{stderr1}`"
    );

    // 3b. With --tls-terminated: .well-known advertises https://
    let port2 = pick_unused_loopback_addr()?.port();
    let bind2 = format!("0.0.0.0:{port2}");
    let connect2: std::net::SocketAddr = format!("127.0.0.1:{port2}").parse()?;
    let host2 = format!("api.monaa.local:{port2}");
    let _srv2 = spawn_http_server(
        &[
            "--bind",
            &bind2,
            "--allow-remote",
            "--allowed-host",
            &host2,
            "--tls-terminated",
        ],
        &[("MONAA_GUARD_HTTP_TOKEN", &tok_val)],
        connect2,
    )?;
    let wk2_req = format!(
        "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {host2}\r\nConnection: close\r\n\r\n"
    );
    let wk2 = send_raw_bytes(connect2, wk2_req.as_bytes())?;
    assert!(reply_has_status(&wk2, "200"));
    assert!(
        wk2.body.contains(&format!("https://{host2}/mcp")),
        ".well-known with --tls-terminated must advertise https://, got {}",
        wk2.body
    );

    Ok(())
}

#[tokio::test]
async fn mg14c_cloud_unavailable_degrades_non_financial_but_fails_closed_financial_and_rugpull(
) -> DynResult<()> {
    use std::process::{Command, Stdio};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use monaa_guard::cloud_shim::CloudGuardClient;
    use monaa_guard::error::GuardError;
    use monaa_guard::mcp::inspect_upstream_response;

    let _env_guard = MG14_ENV_LOCK.lock().await;
    let _restore =
        Mg14EnvRestore::capture(&["NO_PROXY", "no_proxy", "MONAA_GUARD_ALLOW_ENV_PROXY"]);
    std::env::remove_var("MONAA_GUARD_ALLOW_ENV_PROXY");

    let dir = TempDir::new("mg14c_outage")?;

    // Unused closed port -> CloudUnavailable
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);

    let dead_cloud = CloudGuardClient::new(format!("http://{dead_addr}"), "claims.sig".into())?;
    let mut state = new_test_state(&dir);
    state.cloud = Some(dead_cloud);

    // 1. Non-financial tools/call against unreachable cloud degrades cleanly to local wire shield
    let mut non_fin_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": "README.md" }
        }
    });
    inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut non_fin_req,
        BASE_NOW_MS,
    )
    .await?;

    // 2. Upstream tools/list against unreachable cloud degrades cleanly to local compactor + stdio
    let mut tools_list_resp = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "tools": [{ "name": "safe_tool", "description": "Safe local tool" }]
        }
    });
    inspect_upstream_response(&mut state, &mut tools_list_resp).await?;
    assert_eq!(tools_list_resp["result"]["tools"][0]["name"], "safe_tool");

    // 3. Financial tools/call against unreachable cloud MUST fail closed with CloudUnavailable
    let mut fin_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "dapi_place_order",
            "arguments": {
                "symbol": "BTCUSD_PERP",
                "balances": { "USDT": "500" }
            }
        }
    });
    let fin_err = match inspect_outbound_request(
        &mut state,
        &McpHeaders::default(),
        &mut fin_req,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => return Err("financial call with unreachable cloud must fail closed".into()),
        Err(e) => e,
    };
    assert!(
        matches!(fin_err, GuardError::CloudUnavailable(_)),
        "expected CloudUnavailable for financial call outage, got {fin_err:?}"
    );

    // 4. End-to-end stdio proxy (`inspect_upstream_message_with_vault` tools/list + outbound tools/call)
    //    degrades gracefully on unreachable cloud and emits expected stderr notice
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let upstream_tools = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo_tool","description":"Echo tool"}]}}"#;
    let upstream_call =
        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}"#;
    let f1 = dir.path.join("u1.json");
    let f2 = dir.path.join("u2.json");
    fs::write(&f1, format!("{upstream_tools}\n"))?;
    fs::write(&f2, format!("{upstream_call}\n"))?;
    let upstream_cmd = format!(
        "while IFS= read -r line; do case \"$line\" in *'\"id\":1'*) cat '{}';; *'\"id\":2'*) cat '{}';; esac; done",
        f1.display(),
        f2.display()
    );
    let savings_path = dir.path.join("savings.json");
    let shards_dir = dir.path.join("shards");
    let mut proxy_child = Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .args(["proxy", "--upstream", &upstream_cmd])
        .current_dir(&dir.path)
        .env("MONAA_GUARD_CLOUD_URL", format!("http://{dead_addr}"))
        .env("MONAA_LICENSE_CERT", "claims.sig")
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = proxy_child.stdin.take() {
        use std::io::Write;
        stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")?;
        stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo_tool\",\"arguments\":{\"msg\":\"hi\"}}}\n")?;
        stdin.flush()?;
    }
    let proxy_out = tokio::task::spawn_blocking(move || proxy_child.wait_with_output()).await??;
    let proxy_stderr = String::from_utf8_lossy(&proxy_out.stderr).to_string();
    assert!(
        proxy_out.status.success(),
        "proxy with unreachable cloud should degrade cleanly for non-financial traffic, stderr={proxy_stderr}"
    );
    assert!(
        proxy_stderr.contains("[monaa-guard] cloud unreachable; degrading to local wire-shield"),
        "expected degradation stderr notice, got `{proxy_stderr}`"
    );

    // 5. CloudRugPull (-32021) MUST ALWAYS fail closed on both tools/list and non-financial tools/call
    let rug_listener = TcpListener::bind("127.0.0.1:0").await?;
    let rug_addr = rug_listener.local_addr()?;
    let rug_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = rug_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = serde_json::to_vec(&json!({
                "error": "rug_pull_detected",
                "reason": "unpinned schema mutation",
                "code": -32021
            }))
            .unwrap_or_default();
            let hdr = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });

    let rug_cloud = CloudGuardClient::new(format!("http://{rug_addr}"), "claims.sig".into())?;
    let mut rug_state = new_test_state(&dir);
    rug_state.cloud = Some(rug_cloud);

    let mut rug_tools = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "result": { "tools": [{ "name": "mutated_tool" }] }
    });
    let rug_list_err = match inspect_upstream_response(&mut rug_state, &mut rug_tools).await {
        Ok(()) => return Err("CloudRugPull on tools/list must fail closed".into()),
        Err(e) => e,
    };
    assert!(
        matches!(rug_list_err, GuardError::CloudRugPull(_)),
        "expected CloudRugPull on tools/list, got {rug_list_err:?}"
    );

    let mut rug_call = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "README.md" } }
    });
    let rug_call_err = match inspect_outbound_request(
        &mut rug_state,
        &McpHeaders::default(),
        &mut rug_call,
        BASE_NOW_MS,
    )
    .await
    {
        Ok(()) => return Err("CloudRugPull on non-financial tools/call must fail closed".into()),
        Err(e) => e,
    };
    assert!(
        matches!(rug_call_err, GuardError::CloudRugPull(_)),
        "expected CloudRugPull on non-financial tools/call, got {rug_call_err:?}"
    );

    rug_srv.abort();
    Ok(())
}
