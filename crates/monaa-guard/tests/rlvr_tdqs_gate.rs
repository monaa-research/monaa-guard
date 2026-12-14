#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use monaa_guard::mcp::standalone_mcp_tools;
use serde_json::{json, Value};

type DynResult<T> = Result<T, Box<dyn std::error::Error>>;

struct ToolTdqsScore {
    name: String,
    output_schema: f64,
    de_redundancy: f64,
    action_semantics: f64,
    input_contract: f64,
    annotations_sync: f64,
    total: f64,
    notes: Vec<String>,
}

const ACTION_VERBS: &[&str] = &[
    "Audits ",
    "Compacts ",
    "Reads ",
    "Benchmarks ",
    "Inspects ",
    "Classifies ",
    "Prunes ",
    "Evaluates ",
    "Retrieves ",
    "Evicts ",
];

const HINT_KEYWORDS: &[&str] = &[
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
];

const PARAM_TYPE_DUPLICATION_PHRASES: &[&str] = &[
    "(required string",
    "(optional string",
    "(optional boolean",
    "(required boolean",
    "(optional integer",
    "(required integer",
    "(required array",
    "properties: {}",
    "additionalProperties: false",
    "Returns JSON {",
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
        "monaa_recover_lines",
        "monaa_connect",
        "monaa_compact_github_pr",
        "monaa_compact_url_or_gist",
    ];
    let mentions_other = siblings.iter().any(|&s| s != name && desc.contains(s));
    let has_guidance = desc.contains("Use this")
        || desc.contains("Choose this")
        || desc.contains("Use before")
        || desc.contains("choose `monaa_")
        || desc.contains("use `monaa_");
    mentions_other && has_guidance
}

fn score_tool_glama_tdqs(tool: &Value) -> ToolTdqsScore {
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

    // 1. Structured outputSchema contract (0.00..=1.00)
    let mut output_schema = 0.0;
    if let Some(os) = tool.get("outputSchema").and_then(Value::as_object) {
        let is_obj = os.get("type").and_then(Value::as_str) == Some("object");
        let strict_ap = os.get("additionalProperties").and_then(Value::as_bool) == Some(false);
        if is_obj && strict_ap {
            output_schema += 0.35;
        } else {
            notes.push("outputSchema must be object with additionalProperties=false".to_string());
        }
        let req_keys: Vec<&str> = os
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let props_opt = os.get("properties").and_then(Value::as_object);
        if !req_keys.is_empty()
            && props_opt.is_some_and(|p| req_keys.iter().all(|k| p.contains_key(*k)))
        {
            output_schema += 0.30;
        } else {
            notes.push("outputSchema.required invalid or not subset of properties".to_string());
        }
        if let Some(props) = props_opt {
            if !props.is_empty() {
                let valid_fields = props
                    .values()
                    .filter(|fs| {
                        let has_type = fs.get("type").and_then(Value::as_str).is_some();
                        let has_desc = fs
                            .get("description")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .is_some_and(|d| d.len() >= 15);
                        let array_ok = fs.get("type").and_then(Value::as_str) != Some("array")
                            || fs.get("items").is_some();
                        has_type && has_desc && array_ok
                    })
                    .count();
                output_schema += 0.35 * ((valid_fields as f64) / (props.len() as f64));
                if valid_fields != props.len() {
                    notes.push(
                        "some outputSchema properties lack type/description/items".to_string(),
                    );
                }
            } else {
                notes.push("outputSchema.properties empty".to_string());
            }
        }
    } else {
        notes.push("missing outputSchema".to_string());
    }

    // 2. Glama De-Redundancy Check (0.00..=1.00)
    // Penalizes verbatim restatement of annotation hint keys or parameter schema type/default/JSON dumps.
    let mut de_redundancy = 0.0;
    let quotes_hints = HINT_KEYWORDS.iter().any(|h| desc.contains(h));
    if !quotes_hints {
        de_redundancy += 0.40;
    } else {
        notes.push("description redundantly restates annotation hint names".to_string());
    }
    let repeats_param_types = PARAM_TYPE_DUPLICATION_PHRASES
        .iter()
        .any(|p| desc.contains(p));
    if !repeats_param_types {
        de_redundancy += 0.35;
    } else {
        notes.push(
            "description redundantly restates inputSchema parameter types or JSON dumps"
                .to_string(),
        );
    }
    let repeats_enum_bracket = desc.contains("enum:") || desc.contains("[\"all\",");
    if !repeats_enum_bracket {
        de_redundancy += 0.25;
    } else {
        notes.push("description redundantly repeats schema enum syntax".to_string());
    }

    // 3. Action Clarity, Non-Obvious Semantics & Sibling Routing (0.00..=1.00)
    let mut action_semantics = 0.0;
    if title.len() >= 3 && title != name && !title.contains('_') {
        action_semantics += 0.20;
    } else {
        notes.push("weak/missing title".to_string());
    }
    let name_words: BTreeSet<&str> = name
        .strip_prefix("monaa_")
        .unwrap_or(&name)
        .split('_')
        .filter(|w| !w.is_empty())
        .collect();
    let first_sentence = desc.split(". ").next().unwrap_or("");
    let non_tautological = desc.len() >= 160
        && starts_with_action_verb(desc)
        && first_sentence.len() >= 60
        && first_sentence
            .split_whitespace()
            .filter(|w| !name_words.contains(w.to_ascii_lowercase().as_str()))
            .count()
            >= 8;
    if non_tautological {
        action_semantics += 0.30;
    } else {
        notes.push("weak action verb or tautological opening".to_string());
    }
    let explains_runtime_guarantees = desc.contains("without ")
        || desc.contains("in memory")
        || desc.contains("locally")
        || desc.contains("zero external")
        || desc.contains("zero mutations");
    if explains_runtime_guarantees {
        action_semantics += 0.25;
    } else {
        notes.push("missing non-obvious runtime guarantees".to_string());
    }
    if has_sibling_differentiation(&name, desc) {
        action_semantics += 0.25;
    } else {
        notes.push("missing sibling-tool routing criteria".to_string());
    }

    // 4. Input Contract Completeness & Cleanliness (0.00..=1.00)
    let mut input_contract = 0.0;
    let in_schema = tool.get("inputSchema").unwrap_or(&Value::Null);
    let in_obj_ok = in_schema.get("type").and_then(Value::as_str) == Some("object")
        && in_schema
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);
    let in_req: Vec<&str> = in_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let in_props = in_schema.get("properties").and_then(Value::as_object);
    if in_obj_ok && in_props.is_some_and(|p| in_req.iter().all(|r| p.contains_key(*r))) {
        input_contract += 0.25;
    } else {
        notes
            .push("inputSchema lacks object/additionalProperties=false/valid required".to_string());
    }
    if let Some(props) = in_props {
        if props.is_empty() {
            input_contract += 0.75;
        } else {
            let mut described = 0usize;
            let mut constraints_ok = true;
            for (pname, ps) in props {
                let pdesc = ps
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if pdesc.len() >= 25 {
                    described += 1;
                } else {
                    notes.push(format!("short/missing input description for `{pname}`"));
                }
                if !in_req.contains(&pname.as_str()) && ps.get("default").is_none() {
                    constraints_ok = false;
                    notes.push(format!(
                        "optional parameter `{pname}` missing JSON Schema default"
                    ));
                }
                if ps.get("type").and_then(Value::as_str) == Some("array")
                    && ps.get("items").is_none()
                {
                    constraints_ok = false;
                    notes.push(format!("array parameter `{pname}` missing items schema"));
                }
            }
            input_contract += 0.35 * ((described as f64) / (props.len() as f64));
            if constraints_ok {
                input_contract += 0.40;
            }
        }
    }

    // 5. Annotations Alignment & Consistency (0.00..=1.00)
    let mut annotations_sync = 0.0;
    let ann = tool.get("annotations").unwrap_or(&Value::Null);
    let ann_title_ok = ann
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|t| !t.is_empty());
    let ro = ann.get("readOnlyHint").and_then(Value::as_bool);
    let des = ann.get("destructiveHint").and_then(Value::as_bool);
    let idem = ann.get("idempotentHint").and_then(Value::as_bool);
    let open = ann.get("openWorldHint").and_then(Value::as_bool);
    if ann_title_ok && ro.is_some() && des.is_some() && idem.is_some() && open.is_some() {
        annotations_sync += 0.40;
    } else {
        notes.push("missing annotations.title or boolean MCP annotations".to_string());
    }
    let expected_open = matches!(
        name.as_str(),
        "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
    );
    if ro == Some(true) && des == Some(false) && idem == Some(true) && open == Some(expected_open) {
        annotations_sync += 0.60;
    } else {
        notes.push("annotation flags conflict with tool side-effect/egress semantics".to_string());
    }

    let total =
        output_schema + de_redundancy + action_semantics + input_contract + annotations_sync;
    ToolTdqsScore {
        name,
        output_schema,
        de_redundancy,
        action_semantics,
        input_contract,
        annotations_sync,
        total,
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
fn rlvr_tdqs_gate_verifies_glama_de_redundant_schemas_and_output_contracts() -> DynResult<()> {
    let bin = resolve_monaa_guard_bin();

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
    assert_eq!(responses.len(), 2);
    assert_eq!(
        responses[0]["result"]["serverInfo"]["version"],
        expected_ver
    );

    let tools = responses[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing result.tools array")?;
    assert_eq!(
        tools.len(),
        11,
        "expected 11 MCP tools, got {}",
        tools.len()
    );
    assert_eq!(
        tools,
        &standalone_mcp_tools(),
        "binary tools/list output diverged from standalone_mcp_tools()"
    );

    let scores: Vec<ToolTdqsScore> = tools.iter().map(score_tool_glama_tdqs).collect();
    let avg = scores.iter().map(|s| s.total).sum::<f64>() / (scores.len() as f64);

    println!(
        "\nGlama-Aligned RLVR TDQS Scorecard (11 tools, avg={:.2}/5.00, tools/list={} bytes):",
        avg,
        stdout_str.lines().nth(1).map_or(0, str::len)
    );
    for s in &scores {
        println!(
            "  - {:<26} total={:.2}/5.00 [out_schema={:.2} de_redundancy={:.2} semantics={:.2} input={:.2} annotations={:.2}] {}",
            s.name,
            s.total,
            s.output_schema,
            s.de_redundancy,
            s.action_semantics,
            s.input_contract,
            s.annotations_sync,
            if s.notes.is_empty() {
                "OK".to_string()
            } else {
                format!("notes={:?}", s.notes)
            }
        );
    }

    for s in &scores {
        assert!(
            s.total >= 4.85,
            "tool `{}` Glama TDQS {:.2} < 4.85 (notes: {:?})",
            s.name,
            s.total,
            s.notes
        );
    }
    assert!(avg >= 4.85, "average Glama TDQS {:.2} < 4.85", avg);

    Ok(())
}
