#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

type DynResult<T> = Result<T, Box<dyn std::error::Error>>;

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> DynResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct OutputQualityScore {
    tool: &'static str,
    anchor_preservation: f64,
    noise_elimination: f64,
    schema_validation: f64,
    actionable_diagnostics: f64,
    determinism_speed: f64,
    total: f64,
    latency_us: u128,
}

fn validate_against_schema(val: &Value, schema: &Value, path: &str) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Err(format!("{path}: schema is not an object"));
    };

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => val.is_object(),
            "array" => val.is_array(),
            "string" => val.is_string(),
            "integer" => val.is_i64() || val.is_u64(),
            "number" => val.is_number(),
            "boolean" => val.is_boolean(),
            "null" => val.is_null(),
            other => return Err(format!("{path}: unsupported schema type `{other}`")),
        };
        if !type_ok {
            return Err(format!("{path}: expected `{expected_type}`, got {val}"));
        }
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_vals.iter().any(|allowed| allowed == val) {
            return Err(format!("{path}: value {val} not in enum {enum_vals:?}"));
        }
    }

    if let Some(num) = val.as_f64() {
        if let Some(min_v) = schema_obj.get("minimum").and_then(Value::as_f64) {
            if num < min_v {
                return Err(format!("{path}: {num} < minimum {min_v}"));
            }
        }
        if let Some(max_v) = schema_obj.get("maximum").and_then(Value::as_f64) {
            if num > max_v {
                return Err(format!("{path}: {num} > maximum {max_v}"));
            }
        }
    }

    if let Some(obj) = val.as_object() {
        let props = schema_obj.get("properties").and_then(Value::as_object);
        if let Some(req_arr) = schema_obj.get("required").and_then(Value::as_array) {
            for r in req_arr.iter().filter_map(Value::as_str) {
                if !obj.contains_key(r) {
                    return Err(format!("{path}: missing required key `{r}`"));
                }
            }
        }
        if schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false)
        {
            for k in obj.keys() {
                if !props.is_some_and(|p| p.contains_key(k)) {
                    return Err(format!("{path}: unexpected additional property `{k}`"));
                }
            }
        }
        if let Some(prop_map) = props {
            for (k, v) in obj {
                if let Some(sub_schema) = prop_map.get(k) {
                    validate_against_schema(v, sub_schema, &format!("{path}.{k}"))?;
                }
            }
        }
    }

    if let Some(arr) = val.as_array() {
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema(item, item_schema, &format!("{path}[{idx}]"))?;
            }
        }
    }

    Ok(())
}

fn run_mcp_batch(ws: &TempWorkspace, requests: &[Value]) -> DynResult<(Vec<Value>, u128)> {
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let savings_path = ws.dir.join("savings.json");
    let shards_dir = ws.dir.join("shards");
    let mut payload = String::new();
    for req in requests {
        payload.push_str(&serde_json::to_string(req)?);
        payload.push('\n');
    }

    let start = Instant::now();
    let mut child = Command::new(bin)
        .args(["--shards-dir"])
        .arg(&shards_dir)
        .arg("mcp")
        .current_dir(&ws.dir)
        .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
        .env("MONAA_OUTPUT_MODE", "normal")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
        stdin.flush()?;
    }

    let out = child.wait_with_output()?;
    let elapsed_us = start.elapsed().as_micros();
    assert!(
        out.status.success(),
        "monaa-guard mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Vec<Value> = String::from_utf8(out.stdout)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((parsed, elapsed_us))
}

#[test]
fn rlvr_output_quality_gate_verifies_all_seven_tools() -> DynResult<()> {
    let ws = TempWorkspace::new("rlvr_oq_gate")?;

    // Build noisy compiler/test fixture wrapped in ANSI escapes + \r progress + node_modules/target bloat + anchors.
    let mut noisy_build_log = String::new();
    for i in 0..32 {
        noisy_build_log.push_str(&format!(
            "\x1b[1;32m   Compiling\x1b[0m dep_crate_{i} v0.1.{i}\r\x1b[1;32m   Compiling\x1b[0m dep_crate_{i} v0.1.{i} (0.{i}s)\n"
        ));
    }
    for i in 0..24 {
        noisy_build_log.push_str(&format!(
            "workspace/node_modules/pkg-{i}/dist/index.js\nworkspace/target/debug/deps/libfoo_{i}.rlib\n"
        ));
    }
    for i in 0..16 {
        noisy_build_log.push_str(&format!("test suite::fast_unit_{i} ... ok\n"));
    }
    let anchors = [
        "\x1b[1;31merror[E0308]\x1b[0m: mismatched types",
        " --> crates/app/src/auth.rs:142:17",
        "thread 'auth::tests::rejects_expired_token' panicked at crates/app/src/auth.rs:219:9:",
        "    at verifySession (src/web/session.ts:88:14)",
        "test auth::tests::rejects_expired_token ... \x1b[31mFAILED\x1b[0m",
    ];
    for a in anchors {
        noisy_build_log.push_str(a);
        noisy_build_log.push('\n');
    }

    let expected_anchors_plain = [
        "error[E0308]: mismatched types",
        " --> crates/app/src/auth.rs:142:17",
        "thread 'auth::tests::rejects_expired_token' panicked at crates/app/src/auth.rs:219:9:",
        "at verifySession (src/web/session.ts:88:14)",
        "test auth::tests::rejects_expired_token ... FAILED",
    ];

    let mut history_turns = Vec::new();
    history_turns.push(json!({
        "role": "system",
        "content": "Pinned system mandate: forbid unsafe_code and keep auth fail-closed.",
        "is_pinned": false,
        "has_error": false
    }));
    for i in 0..4 {
        let noise = format!("superseded directory scan round {i} ").repeat(12);
        history_turns.push(json!({ "role": "user", "content": noise }));
    }
    history_turns.push(json!({
        "role": "assistant",
        "content": "Pinned architecture invariant: verify HMAC receipts on disk.",
        "is_pinned": true,
        "has_error": false
    }));
    history_turns.push(json!({
        "role": "assistant",
        "content": "Active file context for crates/app/src/auth.rs:142:17 defines validate_jwt_claims().",
        "is_pinned": false,
        "has_error": false
    }));
    history_turns.push(json!({
        "role": "assistant",
        "content": "Unresolved error[E0308]: expected TokenClaims at crates/app/src/auth.rs:142:17",
        "is_pinned": false,
        "has_error": false
    }));
    history_turns.push(json!({
        "role": "user",
        "content": "Inspect latest failure inside crates/app/src/auth.rs"
    }));
    history_turns.push(
        json!({ "role": "assistant", "content": "Reading crates/app/src/auth.rs lines 135..155." }),
    );
    history_turns.push(json!({ "role": "user", "content": "Confirm unit test failures." }));
    history_turns.push(json!({ "role": "assistant", "content": "Preparing patch for auth.rs." }));

    let requests = vec![
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2026-07-28" } }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        // 3 & 4: monaa_compact_payload (deterministic repeat check + savings write check)
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "monaa_compact_payload", "arguments": { "payload": &noisy_build_log, "record_savings": false } } }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "monaa_compact_payload", "arguments": { "payload": &noisy_build_log, "record_savings": true } } }),
        // 5, 6, 7: monaa_check_command_safety (.env block, rm -rf block, allow)
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "monaa_check_command_safety", "arguments": { "tool_name": "read_file", "path": "/repo/.env.production" } } }),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "monaa_check_command_safety", "arguments": { "tool_name": "bash", "candidate_input": "rm -rf /tmp/sensitive" } } }),
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": "monaa_check_command_safety", "arguments": { "tool_name": "read_file", "path": "crates/app/src/auth.rs" } } }),
        json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": { "name": "monaa_check_command_safety", "arguments": { "tool_name": "read_file", "path": "/repo/.env.production" } } }),
        // 9 & 10: monaa_evict_history (repeat idempotent pair)
        json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "monaa_evict_history", "arguments": { "turns": &history_turns, "max_tokens": 180, "keep_recent": 4 } } }),
        json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "monaa_evict_history", "arguments": { "turns": &history_turns, "max_tokens": 180, "keep_recent": 4 } } }),
        // 11 & 12: monaa_route_effort (high security/errors + repeat)
        json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": { "name": "monaa_route_effort", "arguments": { "prompt": "audit security vulnerability in token parser", "payload_tokens": 4200, "error_lines": 6, "security_triggered": true } } }),
        json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": { "name": "monaa_route_effort", "arguments": { "prompt": "audit security vulnerability in token parser", "payload_tokens": 4200, "error_lines": 6, "security_triggered": true } } }),
        // 13 & 14: monaa_inspect_policy (all + firewall slice + repeat)
        json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": { "name": "monaa_inspect_policy", "arguments": { "section": "all" } } }),
        json!({ "jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": { "name": "monaa_inspect_policy", "arguments": { "section": "all" } } }),
        // 15 & 16: monaa_savings_report (repeat after savings recorded)
        json!({ "jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": { "name": "monaa_savings_report", "arguments": {} } }),
        json!({ "jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": { "name": "monaa_savings_report", "arguments": {} } }),
        // 17: monaa_doctor
        json!({ "jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": { "name": "monaa_doctor", "arguments": { "iterations": 200 } } }),
    ];

    let (resps, total_batch_us) = run_mcp_batch(&ws, &requests)?;
    assert_eq!(resps.len(), requests.len());

    let tools_arr = resps[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing tools")?;
    let mut output_schemas: BTreeMap<String, Value> = BTreeMap::new();
    for t in tools_arr {
        if let (Some(name), Some(os)) =
            (t.get("name").and_then(Value::as_str), t.get("outputSchema"))
        {
            output_schemas.insert(name.to_string(), os.clone());
        }
    }
    assert_eq!(output_schemas.len(), 11);

    let mut scores: Vec<OutputQualityScore> = Vec::with_capacity(7);

    // 1. monaa_compact_payload
    {
        let r3 = &resps[2]["result"];
        let r4 = &resps[3]["result"];
        let comp_text = r3["content"][0]["text"].as_str().unwrap_or("");
        let sc = &r3["structuredContent"];

        let all_anchors_ok = expected_anchors_plain.iter().all(|a| comp_text.contains(a))
            && sc["preserved_anchors_count"].as_u64().unwrap_or(0) >= 5;
        let orig = sc["original_bytes"].as_u64().unwrap_or(0);
        let saved = sc["saved_bytes"].as_u64().unwrap_or(0);
        let reduction_pct = (saved * 100) / orig.max(1);
        let noise_ok = reduction_pct >= 45
            && !comp_text.contains('\x1b')
            && !comp_text.contains('\r')
            && !comp_text.contains("dep_crate_5")
            && !comp_text.contains("pkg-5");
        let schema_ok = validate_against_schema(
            sc,
            &output_schemas["monaa_compact_payload"],
            "monaa_compact_payload",
        )
        .is_ok();
        let diag_ok = sc["compression_ratio"].as_f64().unwrap_or(0.0) >= 0.45
            && sc["tokens_saved"].as_u64().unwrap_or(0) > 0
            && sc["bloat_lines_stripped"].as_u64().unwrap_or(0) > 0;
        let det_ok =
            r3["content"] == r4["content"] && r3["structuredContent"] == r4["structuredContent"];

        let s = OutputQualityScore {
            tool: "monaa_compact_payload",
            anchor_preservation: if all_anchors_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [all_anchors_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: total_batch_us / (requests.len() as u128),
        };
        assert_eq!(
            s.total, 5.0,
            "monaa_compact_payload reduction={reduction_pct}% text={comp_text}"
        );
        scores.push(s);
    }

    // 2. monaa_check_command_safety
    {
        let b_env = &resps[4]["result"]["structuredContent"];
        let b_rm = &resps[5]["result"]["structuredContent"];
        let allow = &resps[6]["result"]["structuredContent"];
        let b_env_repeat = &resps[7]["result"]["structuredContent"];

        let anchor_ok = b_env["matched_span"].as_str() == Some(".env")
            && b_rm["matched_span"].as_str() == Some("rm -rf")
            && b_env["rpc_code"] == -32022
            && allow["rpc_code"] == 0
            && allow["verdict"] == "ALLOW";
        let text_json_ok = serde_json::from_str::<Value>(
            resps[4]["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or(""),
        )
        .is_ok();
        let schema_ok = [b_env, b_rm, allow].into_iter().all(|v| {
            validate_against_schema(
                v,
                &output_schemas["monaa_check_command_safety"],
                "monaa_check_command_safety",
            )
            .is_ok()
        });
        let diag_ok = b_env["rule_id"]
            .as_str()
            .is_some_and(|r| r == "WIRE-PATH-DOTENV-SECRET")
            && b_rm["rule_id"]
                .as_str()
                .is_some_and(|r| r == "WIRE-CMD-DESTRUCTIVE-RM")
            && b_env["remediation"]
                .as_str()
                .is_some_and(|m| m.len() >= 30 && m.contains(".env.example"))
            && b_rm["remediation"]
                .as_str()
                .is_some_and(|m| m.len() >= 30 && !m.contains("generic"));
        let det_ok = b_env["verdict"] == b_env_repeat["verdict"]
            && b_env["rule_id"] == b_env_repeat["rule_id"]
            && b_env["matched_span"] == b_env_repeat["matched_span"]
            && b_env["remediation"] == b_env_repeat["remediation"]
            && b_env["latency_us"].as_u64().unwrap_or(u64::MAX) < 1_000;

        let s = OutputQualityScore {
            tool: "monaa_check_command_safety",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if text_json_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, text_json_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: b_env["latency_us"].as_u64().unwrap_or(1) as u128,
        };
        assert_eq!(s.total, 5.0, "monaa_check_command_safety b_env={b_env}");
        scores.push(s);
    }

    // 3. monaa_evict_history
    {
        let ev1 = &resps[8]["result"]["structuredContent"];
        let ev2 = &resps[9]["result"]["structuredContent"];
        let contents: Vec<&str> = ev1["turns"]
            .as_array()
            .ok_or("missing turns")?
            .iter()
            .filter_map(|t| t["content"].as_str())
            .collect();

        let anchor_ok = contents.iter().any(|c| c.contains("forbid unsafe_code"))
            && contents.iter().any(|c| c.contains("verify HMAC receipts"))
            && contents.iter().any(|c| c.contains("validate_jwt_claims()"))
            && contents
                .iter()
                .any(|c| c.contains("Unresolved error[E0308]"))
            && contents
                .iter()
                .any(|c| c.contains("Preparing patch for auth.rs."));
        let saved = ev1["tokens_saved"].as_u64().unwrap_or(0);
        let evicted = ev1["evicted_turns"].as_u64().unwrap_or(0);
        let retained = ev1["retained_turns"].as_u64().unwrap_or(0);
        let noise_ok = evicted == 4
            && retained == 8
            && saved > 0
            && ev1["tokens_after"].as_u64().unwrap_or(u64::MAX) <= 180
            && !contents
                .iter()
                .any(|c| c.contains("superseded directory scan"));
        let schema_ok = validate_against_schema(
            ev1,
            &output_schemas["monaa_evict_history"],
            "monaa_evict_history",
        )
        .is_ok();
        let diag_ok = ev1["rationale"]
            .as_str()
            .is_some_and(|r| r.contains("Evicted 4") && r.contains("retained 8"));
        let det_ok = ev1 == ev2;

        let s = OutputQualityScore {
            tool: "monaa_evict_history",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: 1,
        };
        assert_eq!(s.total, 5.0, "monaa_evict_history ev1={ev1}");
        scores.push(s);
    }

    // 4. monaa_route_effort
    {
        let r1 = &resps[10]["result"]["structuredContent"];
        let r2 = &resps[11]["result"]["structuredContent"];
        let anchor_ok = r1["tier"] == "high"
            && r1["suggested_model_class"] == "frontier-reasoning"
            && r1["max_output_tokens"] == 4096;
        let noise_ok = !r1.to_string().contains('\x1b');
        let schema_ok = validate_against_schema(
            r1,
            &output_schemas["monaa_route_effort"],
            "monaa_route_effort",
        )
        .is_ok();
        let diag_ok = r1["reason"].as_str().is_some_and(|s| s.len() >= 15);
        let det_ok = r1 == r2;

        let s = OutputQualityScore {
            tool: "monaa_route_effort",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: 1,
        };
        assert_eq!(s.total, 5.0);
        scores.push(s);
    }

    // 5. monaa_inspect_policy
    {
        let p1 = &resps[12]["result"]["structuredContent"];
        let p2 = &resps[13]["result"]["structuredContent"];
        let serialized = p1.to_string();
        let anchor_ok = p1["byok_key_custody_local_only"] == true
            && p1["outbound_llm_keys_transmitted"] == 0
            && p1["firewall"]["blocked_path_patterns"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == ".env"));
        let noise_ok = !serialized.contains('\x1b')
            && !serialized.contains("monaa-billing")
            && !serialized.contains("MONAA_LICENSE_CERT");
        let schema_ok = validate_against_schema(
            p1,
            &output_schemas["monaa_inspect_policy"],
            "monaa_inspect_policy",
        )
        .is_ok();
        let diag_ok = p1["firewall"]["blocked_rpc_codes"]["dangerous_command_or_secret_path"]
            == -32022
            && p1["compactor"]["bloat_categories"].is_array();
        let det_ok = p1 == p2;

        let s = OutputQualityScore {
            tool: "monaa_inspect_policy",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: 1,
        };
        assert_eq!(s.total, 5.0);
        scores.push(s);
    }

    // 6. monaa_savings_report
    {
        let s1 = &resps[14]["result"]["structuredContent"];
        let s2 = &resps[15]["result"]["structuredContent"];
        let anchor_ok = s1["responses_compacted"].as_u64() == Some(1)
            && s1["total_tokens_saved"].as_u64().unwrap_or(0) > 0;
        let noise_ok = s1["terminal_card"]
            .as_str()
            .is_some_and(|c| !c.contains('\x1b'));
        let schema_ok = validate_against_schema(
            s1,
            &output_schemas["monaa_savings_report"],
            "monaa_savings_report",
        )
        .is_ok();
        let diag_ok = s1["terminal_card"]
            .as_str()
            .is_some_and(|c| c.contains("Tokens Saved"))
            && s1["effective_quota_multiplier"].as_f64().unwrap_or(0.0) >= 1.0;
        let det_ok = s1 == s2;

        let s = OutputQualityScore {
            tool: "monaa_savings_report",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: 1,
        };
        assert_eq!(s.total, 5.0);
        scores.push(s);
    }

    // 7. monaa_doctor
    {
        let d = &resps[16]["result"]["structuredContent"];
        let anchor_ok = d["byok_key_custody_local_only"] == true
            && d["outbound_llm_keys_transmitted"] == 0
            && d["metadata_only_cloud_shim"] == true;
        let noise_ok = !d.to_string().contains('\x1b');
        let schema_ok =
            validate_against_schema(d, &output_schemas["monaa_doctor"], "monaa_doctor").is_ok();
        let diag_ok = d["mode_summary"].as_str().is_some_and(|m| m.len() >= 20)
            && d["p50_latency_us"].as_u64().unwrap_or(0) >= 1;
        let det_ok = d["p99_latency_us"].as_u64().unwrap_or(u64::MAX) < 1_000;

        let s = OutputQualityScore {
            tool: "monaa_doctor",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: d["p50_latency_us"].as_u64().unwrap_or(1) as u128,
        };
        assert_eq!(s.total, 5.0);
        scores.push(s);
    }

    // 8. monaa_recover_lines (interactive session: spool via monaa_compact_payload then hydrate & repeat)
    {
        use std::io::BufRead;

        let bin = env!("CARGO_BIN_EXE_monaa-guard");
        let savings_path = ws.dir.join("savings_rec.json");
        let shards_dir = ws.dir.join("shards_rec");
        let mut child = Command::new(bin)
            .args(["--shards-dir"])
            .arg(&shards_dir)
            .arg("mcp")
            .current_dir(&ws.dir)
            .env("MONAA_GUARD_SAVINGS_PATH", &savings_path)
            .env("MONAA_OUTPUT_MODE", "normal")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("failed opening child stdin")?;
        let stdout = child.stdout.take().ok_or("failed opening child stdout")?;
        let mut reader = std::io::BufReader::new(stdout);

        let req_compact = json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "monaa_compact_payload",
                "arguments": { "payload": &noisy_build_log, "record_savings": false }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(&req_compact)?)?;
        stdin.flush()?;
        let mut line1 = String::new();
        reader.read_line(&mut line1)?;
        let compact_resp: Value = serde_json::from_str(line1.trim())?;
        let rec_id = compact_resp["result"]["_meta"]["recovery_id"]
            .as_str()
            .ok_or("missing _meta.recovery_id on compacted payload")?
            .to_string();

        let req_rec = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "monaa_recover_lines",
                "arguments": { "recovery_id": &rec_id, "start_line": 1, "limit": 120, "contains": "dep_crate_5" }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(&req_rec)?)?;
        writeln!(stdin, "{}", serde_json::to_string(&req_rec)?)?;
        stdin.flush()?;
        drop(stdin);

        let mut line2 = String::new();
        let mut line3 = String::new();
        reader.read_line(&mut line2)?;
        reader.read_line(&mut line3)?;
        let status = child.wait()?;
        assert!(status.success());

        let r_a: Value = serde_json::from_str(line2.trim())?;
        let r_b: Value = serde_json::from_str(line3.trim())?;
        let sc_a = &r_a["result"]["structuredContent"];
        let sc_b = &r_b["result"]["structuredContent"];

        let anchor_ok = sc_a["content"]
            .as_str()
            .is_some_and(|c| c.contains("dep_crate_5 "))
            && sc_a["returned_lines"].as_u64() == Some(1);
        let noise_ok = !sc_a["content"]
            .as_str()
            .unwrap_or("")
            .contains("dep_crate_6");
        let schema_ok = validate_against_schema(
            sc_a,
            &output_schemas["monaa_recover_lines"],
            "monaa_recover_lines",
        )
        .is_ok();
        let diag_ok =
            sc_a["recovery_id"].as_str() == Some(rec_id.as_str()) && sc_a["has_more"] == false;
        let det_ok = sc_a == sc_b;

        let s = OutputQualityScore {
            tool: "monaa_recover_lines",
            anchor_preservation: if anchor_ok { 1.0 } else { 0.0 },
            noise_elimination: if noise_ok { 1.0 } else { 0.0 },
            schema_validation: if schema_ok { 1.0 } else { 0.0 },
            actionable_diagnostics: if diag_ok { 1.0 } else { 0.0 },
            determinism_speed: if det_ok { 1.0 } else { 0.0 },
            total: [anchor_ok, noise_ok, schema_ok, diag_ok, det_ok]
                .into_iter()
                .filter(|&x| x)
                .count() as f64,
            latency_us: 1,
        };
        assert_eq!(s.total, 5.0, "monaa_recover_lines sc_a={sc_a}");
        scores.push(s);
    }

    let avg = scores.iter().map(|s| s.total).sum::<f64>() / (scores.len() as f64);
    println!(
        "\nRLVR Output-Quality Scorecard (8 tools, avg={avg:.2}/5.00, batch={total_batch_us} us):"
    );
    for s in &scores {
        println!(
            "  - {:<26} total={:.2}/5.00 [anchors={:.2} noise={:.2} out_schema={:.2} diag={:.2} det/speed={:.2} latency={}us]",
            s.tool,
            s.total,
            s.anchor_preservation,
            s.noise_elimination,
            s.schema_validation,
            s.actionable_diagnostics,
            s.determinism_speed,
            s.latency_us
        );
        assert!(
            s.total >= 4.85,
            "tool `{}` output quality {:.2} < 4.85",
            s.tool,
            s.total
        );
    }
    assert!(avg >= 4.90, "average output quality {:.2} < 4.90", avg);

    Ok(())
}
