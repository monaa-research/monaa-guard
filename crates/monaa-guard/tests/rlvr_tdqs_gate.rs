#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use monaa_guard::mcp::standalone_mcp_tools;
use serde_json::{json, Value};

type DynResult<T> = Result<T, Box<dyn std::error::Error>>;

struct ToolScore {
    name: String,
    clarity: f64,
    params: f64,
    returns: f64,
    lossiness_ann: f64,
    consistency: f64,
    total: f64,
    desc_bytes: usize,
    notes: Vec<String>,
}

const ACTION_VERBS: &[&str] = &[
    "Evaluates ",
    "Compacts ",
    "Retrieves ",
    "Benchmarks ",
    "Inspects ",
    "Classifies ",
    "Evicts ",
    "Audits ",
    "Prunes ",
    "Routes ",
];

fn starts_with_action_verb(desc: &str) -> bool {
    ACTION_VERBS.iter().any(|v| desc.starts_with(v))
}

fn has_sibling_differentiation(name: &str, desc: &str) -> bool {
    let siblings = [
        "monaa_check_command_safety",
        "monaa_compact_payload",
        "monaa_savings_report",
        "monaa_doctor",
        "monaa_inspect_policy",
        "monaa_route_effort",
        "monaa_evict_history",
    ];
    let mentions_other_tool = siblings
        .iter()
        .any(|&sib| sib != name && desc.contains(sib));
    let has_selection_clause =
        desc.contains("Choose this") || desc.contains("use `monaa_") || desc.contains("instead of");
    mentions_other_tool && has_selection_clause
}

fn score_tool(tool: &Value) -> ToolScore {
    let mut notes = Vec::new();
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let title = tool
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let desc = tool
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    // D1: Action clarity & non-tautology (0.0..=1.0)
    let mut clarity = 0.0;
    if title.len() >= 3 && title != name && !title.contains('_') {
        clarity += 0.25;
    } else {
        notes.push("weak/missing human title".to_string());
    }
    if desc.len() >= 140 && starts_with_action_verb(desc) {
        clarity += 0.25;
    } else {
        notes.push("description <140 chars or missing leading action verb".to_string());
    }
    let name_words: BTreeSet<&str> = name
        .strip_prefix("monaa_")
        .unwrap_or(&name)
        .split('_')
        .filter(|w| !w.is_empty())
        .collect();
    let first_sentence = desc.split(". ").next().unwrap_or("");
    let non_tautological = first_sentence.len() >= 60
        && first_sentence
            .split_whitespace()
            .filter(|w| !name_words.contains(w.to_ascii_lowercase().as_str()))
            .count()
            >= 8;
    if non_tautological {
        clarity += 0.25;
    } else {
        notes.push("tautological opening sentence".to_string());
    }
    if has_sibling_differentiation(&name, desc) {
        clarity += 0.25;
    } else {
        notes.push("missing explicit sibling differentiation".to_string());
    }

    // D2: Parameter schema coverage & constraints (0.0..=1.0)
    let mut params = 0.0;
    let schema = tool.get("inputSchema").unwrap_or(&Value::Null);
    let schema_type_ok = schema.get("type").and_then(Value::as_str) == Some("object");
    let additional_props_false =
        schema.get("additionalProperties").and_then(Value::as_bool) == Some(false);
    let props_obj = schema.get("properties").and_then(Value::as_object);
    let required_list: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let required_subset_ok = required_list
        .iter()
        .all(|r| props_obj.is_some_and(|m| m.contains_key(*r)));
    if schema_type_ok && additional_props_false && required_subset_ok {
        params += 0.25;
    } else {
        notes.push("inputSchema missing object/additionalProperties=false/required".to_string());
    }

    let mut prop_names_in_desc = true;
    if let Some(props) = props_obj {
        if props.is_empty() {
            if desc.contains("Parameters: none") {
                params += 0.75;
            } else {
                params += 0.35;
                notes.push("zero-param tool should state `Parameters: none`".to_string());
            }
        } else {
            let mut described = 0usize;
            let mut constraints_ok = true;
            for (pname, pschema) in props {
                let pdesc = pschema
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if pdesc.len() >= 25 {
                    described += 1;
                } else {
                    notes.push(format!("short/missing description on param `{pname}`"));
                }
                if !desc.contains(&format!("`{pname}`")) && !desc.contains(pname.as_str()) {
                    prop_names_in_desc = false;
                    notes.push(format!("tool description omits param `{pname}`"));
                }
                if let Some(enums) = pschema.get("enum").and_then(Value::as_array) {
                    for ev in enums {
                        if let Some(es) = ev.as_str() {
                            if !pdesc.contains(es) && !desc.contains(es) {
                                constraints_ok = false;
                                notes.push(format!("enum value `{es}` undocumented"));
                            }
                        }
                    }
                }
                let is_req = required_list.contains(&pname.as_str());
                if !is_req
                    && pschema.get("default").is_none()
                    && !pdesc.to_ascii_lowercase().contains("default")
                    && !pdesc.to_ascii_lowercase().contains("omit")
                {
                    constraints_ok = false;
                    notes.push(format!(
                        "optional param `{pname}` missing default/omitted semantics"
                    ));
                }
                if pschema.get("type").and_then(Value::as_str) == Some("array")
                    && pschema.get("items").is_none()
                {
                    constraints_ok = false;
                    notes.push(format!("array param `{pname}` missing `items` schema"));
                }
            }
            params += 0.35 * ((described as f64) / (props.len() as f64));
            if constraints_ok {
                params += 0.40;
            }
        }
    } else {
        notes.push("missing inputSchema.properties object".to_string());
    }

    // D3: Return contract & error transparency (0.0..=1.0)
    let mut returns = 0.0;
    let has_return_shape = desc.contains("Returns")
        && desc.contains("structuredContent")
        && desc.contains("content[0].text")
        && desc.contains('{');
    if has_return_shape {
        returns += 0.60;
    } else {
        notes.push(
            "missing explicit Returns / structuredContent / content[0].text contract".to_string(),
        );
    }
    let has_edge_error_semantics = desc.contains("-32602")
        || desc.contains("-32022")
        || desc.contains("zero-initialized")
        || desc.contains("clamped")
        || desc.contains("evicted_turns == 0");
    if has_edge_error_semantics {
        returns += 0.40;
    } else {
        notes.push("missing edge-case or RPC error code semantics".to_string());
    }

    // D4: Lossiness / side-effect & annotation honesty (0.0..=1.0)
    let mut lossiness_ann = 0.0;
    let ann = tool.get("annotations").unwrap_or(&Value::Null);
    let ro = ann.get("readOnlyHint").and_then(Value::as_bool);
    let des = ann.get("destructiveHint").and_then(Value::as_bool);
    let idem = ann.get("idempotentHint").and_then(Value::as_bool);
    let open = ann.get("openWorldHint").and_then(Value::as_bool);
    if ro.is_some() && des.is_some() && idem.is_some() && open.is_some() {
        lossiness_ann += 0.40;
    } else {
        notes.push("missing one of 4 boolean MCP annotations".to_string());
    }

    let mentions_disk_mutation =
        desc.contains("mutates the local ledger") || desc.contains("record_savings=true");
    let expected_ro = !mentions_disk_mutation;
    let expected_idem = !mentions_disk_mutation;
    let ann_aligned = ro == Some(expected_ro)
        && des == Some(false)
        && idem == Some(expected_idem)
        && open == Some(false);
    if ann_aligned {
        lossiness_ann += 0.30;
    } else {
        notes.push("annotations misaligned with stated disk mutation semantics".to_string());
    }
    let has_lossiness_disclosure = desc.contains("lossless")
        || desc.contains("Lossy on boilerplate")
        || desc.contains("Intentionally lossy");
    if has_lossiness_disclosure {
        lossiness_ann += 0.30;
    } else {
        notes.push("missing explicit lossless vs lossy disclosure".to_string());
    }

    // D5: Schema hygiene & self-consistency (0.0..=1.0)
    let mut consistency = 0.0;
    if prop_names_in_desc {
        consistency += 0.50;
    }
    if !name.is_empty() && !desc.is_empty() && schema.is_object() && ann.is_object() {
        consistency += 0.50;
    } else {
        notes.push("incomplete top-level MCP tool object".to_string());
    }

    let total = clarity + params + returns + lossiness_ann + consistency;
    ToolScore {
        name,
        clarity,
        params,
        returns,
        lossiness_ann,
        consistency,
        total,
        desc_bytes: desc.len(),
        notes,
    }
}

fn resolve_monaa_guard_bin() -> String {
    std::env::var("MONAA_GUARD_BIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_monaa-guard").to_string())
}

#[test]
fn rlvr_tdqs_gate_verifies_zero_cap_tools_list_and_scores_above_threshold() -> DynResult<()> {
    let bin = resolve_monaa_guard_bin();

    // Verify binary version matches Cargo package version (catches stale v0.1.0/v0.1.5 artifacts immediately).
    let ver_out = Command::new(&bin).arg("--version").output()?;
    assert!(
        ver_out.status.success(),
        "`{bin} --version` failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    let expected_ver = env!("CARGO_PKG_VERSION");
    assert!(
        ver_str.contains(expected_ver),
        "stale binary detected: `{bin} --version` reported `{}` instead of `{expected_ver}`",
        ver_str.trim()
    );

    // Spawn standalone MCP stdio server and introspect live initialize + tools/list responses.
    let mut child = Command::new(&bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or("failed capturing monaa-guard mcp stdin")?;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "rlvr-tdqs-gate", "version": expected_ver }
            }
        });
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        });
        let payload = format!(
            "{}\n{}\n",
            serde_json::to_string(&init_req)?,
            serde_json::to_string(&list_req)?
        );
        stdin.write_all(payload.as_bytes())?;
        stdin.flush()?;
    }

    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "`{bin} mcp` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8(out.stdout)?;
    let responses: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        responses.len(),
        2,
        "expected exactly 2 JSON-RPC responses, got {}",
        responses.len()
    );
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["serverInfo"]["version"],
        expected_ver
    );
    assert_eq!(responses[1]["id"], 2);

    let tools = responses[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing result.tools array")?;
    assert_eq!(tools.len(), 7, "expected 7 MCP tools, got {}", tools.len());

    // Enforce byte-for-byte / JSON parity against the compiled source definition.
    let expected_tools = standalone_mcp_tools();
    assert_eq!(
        tools, &expected_tools,
        "binary tools/list output diverged from standalone_mcp_tools()"
    );

    let mut scores = Vec::with_capacity(tools.len());
    for tool in tools {
        scores.push(score_tool(tool));
    }

    let total_sum: f64 = scores.iter().map(|s| s.total).sum();
    let avg_score = total_sum / (scores.len() as f64);

    println!(
        "\nRLVR TDQS Scorecard ({} tools, avg={:.2}/5.00, tools/list={} bytes, version={}):",
        scores.len(),
        avg_score,
        stdout_str.lines().nth(1).map_or(0, str::len),
        expected_ver
    );
    for s in &scores {
        println!(
            "  - {:<26} total={:.2}/5.00 [clarity={:.2} params={:.2} returns={:.2} lossiness/ann={:.2} consistency={:.2} desc_bytes={}] {}",
            s.name,
            s.total,
            s.clarity,
            s.params,
            s.returns,
            s.lossiness_ann,
            s.consistency,
            s.desc_bytes,
            if s.notes.is_empty() {
                "OK".to_string()
            } else {
                format!("notes={:?}", s.notes)
            }
        );
    }

    for s in &scores {
        assert!(
            s.total >= 4.60,
            "tool `{}` RLVR TDQS {:.2} < 4.60 (notes: {:?})",
            s.name,
            s.total,
            s.notes
        );
    }
    assert!(
        avg_score >= 4.75,
        "average RLVR TDQS {:.2} < 4.75",
        avg_score
    );

    Ok(())
}
