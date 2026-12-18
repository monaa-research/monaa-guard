#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use monaa_guard::ci_gate::{
    render_ci_terminal, resolve_model_multiplier, run_ci_gate, CiGateOptions,
};
use monaa_guard::hook::evaluate_post_tool_json;
use monaa_guard::memory_diet::{run_audit_fix, AuditFixOptions};
use monaa_guard::query_prune::{prune_payload_with_query, tokenize_identifiers};
use serde_json::json;

static S2E_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    root: PathBuf,
}

impl TempRepo {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = S2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "monaa_s2e_{tag}_{}_{id}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn bm25f_query_pruner_splits_identifiers_encloses_scope_and_meets_speed_budget() {
    let tokens = tokenize_identifiers("verifyCertificate_ed25519::checkTimeout/v2Api");
    assert!(tokens.contains(&"verify".to_string()));
    assert!(tokens.contains(&"certificate".to_string()));
    assert!(tokens.contains(&"ed25519".to_string()));
    assert!(tokens.contains(&"check".to_string()));
    assert!(tokens.contains(&"timeout".to_string()));
    assert!(tokens.contains(&"v2".to_string()));
    assert!(tokens.contains(&"api".to_string()));

    let mut src = String::new();
    for i in 0..20 {
        src.push_str(&format!(
            "pub fn unrelated_worker_{i}(val: usize) -> usize {{\n    let x = val + {i};\n    x * 2\n}}\n\n"
        ));
    }
    src.push_str(
        "pub fn verifyTokenSignature_rsa(raw_jwt: &str) -> Result<(), &'static str> {\n    if raw_jwt.is_empty() { return Err(\"ERR_JWT_MISSING\"); }\n    Ok(())\n}\n",
    );
    for i in 20..35 {
        src.push_str(&format!(
            "\npub fn decoy_tail_{i}(n: u64) -> u64 {{\n    n.saturating_add({i})\n}}\n"
        ));
    }

    let t0 = Instant::now();
    let pruned = prune_payload_with_query(
        &src,
        "why did verify token signature fail with ERR_JWT_MISSING?",
        220,
        Some("rec_1_abcd"),
    );
    let elapsed_us = t0.elapsed().as_micros();
    assert!(
        elapsed_us < 10_000,
        "unexpectedly slow prune: {elapsed_us}us"
    );
    assert!(pruned
        .compacted_text
        .contains("pub fn verifyTokenSignature_rsa"));
    assert!(pruned.compacted_text.contains("ERR_JWT_MISSING"));
    assert!(!pruned.compacted_text.contains("decoy_tail_30"));
    assert!(pruned
        .compacted_text
        .contains("monaa_recover_lines(\"rec_1_abcd\""));
}

#[test]
fn post_tool_hook_extracts_user_prompt_query_when_present() {
    let mut big_code = String::new();
    for i in 0..40 {
        big_code.push_str(&format!(
            "pub fn noise_fn_{i}(v: i32) -> i32 {{\n    let a = v + {i};\n    let b = a + 1;\n    b\n}}\n"
        ));
    }
    big_code.push_str(
        "pub fn parseStrictHeader_http(raw: &str) -> Result<(), &'static str> {\n    Err(\"WIRE_HEADER_INVALID\")\n}\n",
    );
    let payload = json!({
        "tool_name": "Read",
        "messages": [
            {"role": "user", "content": "check parseStrictHeader_http WIRE_HEADER_INVALID"}
        ],
        "tool_response": big_code
    });
    let res = evaluate_post_tool_json(&payload, Some("normal"));
    assert!(res.is_some());
    if let Some((out, _)) = res {
        let txt = out["tool_response"].as_str().unwrap_or("");
        assert!(txt.contains("parseStrictHeader_http"));
        assert!(txt.contains("WIRE_HEADER_INVALID"));
    }
}

#[test]
fn ast_memory_diet_dry_run_and_fix_preserve_protected_rules(
) -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("diet")?;
    let mut lines = vec![
        "# Engineering Guide".to_string(),
        "Please always consider writing clean, maintainable, modular, SOLID, high-quality software following industry best practices.".to_string(),
        "================================================================".to_string(),
        "- NEVER run `rm -rf` or disable `#![forbid(unsafe_code)]`.".to_string(),
        "- See `@docs/spec.md` and `crates/monaa-guard/src/lib.rs`.".to_string(),
        "```bash".to_string(),
        "cargo test --workspace --locked # keep_me".to_string(),
        "```".to_string(),
    ];
    for i in 0..80 {
        lines.push(format!("## Filler Section {}", i % 4));
        lines.push("Please remember to write clean, idiomatic, readable code and consider edge cases thoughtfully whenever editing files.".to_string());
        lines.push("----------------------------------------------------------------".to_string());
    }
    let claude = repo.root.join("CLAUDE.md");
    let raw = format!("{}\n", lines.join("\n"));
    fs::write(&claude, &raw)?;

    let dry = run_audit_fix(&AuditFixOptions {
        dry_run: true,
        yes: false,
        project_dir: Some(repo.root.clone()),
    })?;
    assert_eq!(dry.len(), 1);
    assert!(!dry[0].applied);
    assert_eq!(fs::read_to_string(&claude)?, raw);

    let applied = run_audit_fix(&AuditFixOptions {
        dry_run: false,
        yes: true,
        project_dir: Some(repo.root.clone()),
    })?;
    assert!(applied[0].applied);
    assert!(applied[0].backup_path.as_ref().is_some_and(|p| p.is_file()));
    let post = fs::read_to_string(&claude)?;
    assert!(post.lines().count() <= 200);
    assert!(post.contains("NEVER run `rm -rf`"));
    assert!(post.contains("@docs/spec.md"));
    assert!(post.contains("cargo test --workspace --locked # keep_me"));
    Ok(())
}

#[test]
fn ci_gate_computes_et_formula_and_flags_secret_exposure() -> Result<(), Box<dyn std::error::Error>>
{
    assert_eq!(resolve_model_multiplier("haiku")?, 0.25);
    assert_eq!(resolve_model_multiplier("sonnet")?, 1.0);
    assert_eq!(resolve_model_multiplier("opus")?, 5.0);

    let repo = TempRepo::new("ci")?;
    fs::write(
        repo.root.join("CLAUDE.md"),
        "# Clean\n- Run `cargo test`.\n",
    )?;
    let clean = run_ci_gate(&CiGateOptions {
        max_effective_tokens: 5_000,
        model_tier: "sonnet".to_string(),
        fail_on_exposure: true,
        project_dir: Some(repo.root.clone()),
    })?;
    assert!(clean.pass);
    assert_eq!(clean.exposures.len(), 0);
    let expected = clean.model_multiplier * (clean.uncached_input_tokens as f64);
    assert!((clean.effective_tokens - expected).abs() < 0.01);

    let fake_key = format!("{}{}", "sk-proj-", "1234567890abcdefghijklmnop");
    fs::write(
        repo.root.join(".mcp.json"),
        serde_json::json!({
            "mcpServers": {
                "bad": { "command": "node", "env": { "OPENAI_API_KEY": fake_key } }
            }
        })
        .to_string(),
    )?;
    let dirty = run_ci_gate(&CiGateOptions {
        max_effective_tokens: 5_000,
        model_tier: "opus".to_string(),
        fail_on_exposure: true,
        project_dir: Some(repo.root.clone()),
    })?;
    assert!(!dirty.pass);
    assert!(!dirty.exposures.is_empty());
    let term = render_ci_terminal(&dirty);
    assert!(term.contains("::error file=.mcp.json"));
    Ok(())
}
