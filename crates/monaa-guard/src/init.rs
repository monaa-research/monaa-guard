use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde_json::{json, Map, Value};

use crate::error::GuardError;
use crate::policy::{check_init_idea_protection, GuardPolicy};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputMode {
    Normal,
    #[default]
    Terse,
    Ultra,
}

impl OutputMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Terse => "terse",
            Self::Ultra => "ultra",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScaffoldReport {
    pub root: PathBuf,
    pub generated_files: Vec<PathBuf>,
}

/// Renders a deterministic `OUTPUT_BUDGET` directive block for `SKILL.md` and `CLAUDE.md`.
pub fn format_output_budget_section(mode: OutputMode) -> String {
    let directive = match mode {
        OutputMode::Normal => {
            "Standard explanation depth; preserve all code, file paths, errors, and verified test counts verbatim."
        }
        OutputMode::Terse => {
            "Omit preambles, apologies, and recap filler; emit code, diffs, tables, and exact file paths/errors first."
        }
        OutputMode::Ultra => {
            "Strict diff/table/bullet fragments only (<= 12 lines unless debugging); zero conversational filler; cite exact paths/exit codes."
        }
    };
    format!(
        "## OUTPUT_BUDGET\n- output_mode: `{}`\n- rule: {directive}\n",
        mode.as_str()
    )
}

fn upsert_claude_hook_entry(
    hooks_obj: &mut Map<String, Value>,
    event_name: &str,
    matcher: &str,
    command: &str,
) {
    let entries_val = hooks_obj
        .entry(event_name.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !entries_val.is_array() {
        *entries_val = Value::Array(Vec::new());
    }
    let Some(entries) = entries_val.as_array_mut() else {
        return;
    };
    let mut found = false;
    for entry in entries.iter_mut() {
        let has_cmd = entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .any(|h| h.get("command").and_then(Value::as_str) == Some(command))
            });
        if has_cmd {
            found = true;
            if event_name == "PreToolUse"
                && entry.get("matcher").and_then(Value::as_str) == Some("Bash|Read|Edit|Write")
            {
                if let Some(obj) = entry.as_object_mut() {
                    obj.insert("matcher".to_string(), Value::String(matcher.to_string()));
                }
            }
        }
    }
    if !found {
        entries.push(json!({
            "matcher": matcher,
            "hooks": [{
                "type": "command",
                "command": command
            }]
        }));
    }
}

fn build_claude_settings_json(existing_raw: Option<&str>) -> Result<String, GuardError> {
    let mut root = existing_raw
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));

    if let Some(root_obj) = root.as_object_mut() {
        let hooks_entry = root_obj
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !hooks_entry.is_object() {
            *hooks_entry = Value::Object(Map::new());
        }
        if let Some(hooks_obj) = hooks_entry.as_object_mut() {
            upsert_claude_hook_entry(hooks_obj, "PreToolUse", ".*", "monaa-guard hook pre-tool");
            upsert_claude_hook_entry(
                hooks_obj,
                "PostToolUse",
                "Bash|Read",
                "monaa-guard hook post-tool",
            );
        }
    }

    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| GuardError::Config(format!("failed serializing .claude/settings.json: {e}")))
}

/// Generates a deterministic prototype scaffold (`SPEC.md`, `TASKS.md`, `SKILL.md`, `CLAUDE.md`, `.mcp.json`, `.claude/settings.json`, `monaa-guard.toml`).
pub fn init_prototype(idea: &str, target_dir: &Path) -> Result<ScaffoldReport, GuardError> {
    init_prototype_with_mode(idea, target_dir, OutputMode::default())
}

/// Generates a deterministic prototype scaffold configured with the requested `OutputMode`.
pub fn init_prototype_with_mode(
    idea: &str,
    target_dir: &Path,
    output_mode: OutputMode,
) -> Result<ScaffoldReport, GuardError> {
    let clean_idea = idea.trim();
    if clean_idea.is_empty() {
        return Err(GuardError::Config(
            "prototype idea must not be empty".to_string(),
        ));
    }
    check_init_idea_protection(clean_idea)?;
    if fs::symlink_metadata(target_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        crate::policy::check_canonical_path_protection(target_dir)?;
    }

    fs::create_dir_all(target_dir)?;

    let claude_dir = target_dir.join(".claude");
    if fs::symlink_metadata(&claude_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        crate::policy::check_canonical_path_protection(&claude_dir)?;
    }
    fs::create_dir_all(&claude_dir)?;

    let spec_path = target_dir.join("SPEC.md");
    let tasks_path = target_dir.join("TASKS.md");
    let skill_path = target_dir.join("SKILL.md");
    let claude_path = target_dir.join("CLAUDE.md");
    let mcp_path = target_dir.join(".mcp.json");
    let claude_settings_path = claude_dir.join("settings.json");
    let policy_path = target_dir.join("monaa-guard.toml");
    let budget_block = format_output_budget_section(output_mode);

    let spec_md = format!(
        "# SPEC.md — Spec-Locked Prototype Contract\n\n\
         ## Product Idea\n{clean_idea}\n\n\
         ## Non-Negotiable Architecture Rules\n\
         - Build the smallest working vertical slice cleanly before adding scope.\n\
         - Maintain 100% BYOK custody: zero LLM API keys leave your local machine.\n\
         - Route MCP traffic through `monaa-guard proxy --upstream <cmd>`.\n\
         - Never execute destructive shell patterns (`rm -rf`) or expose `.env` secrets.\n\n\
         ## Acceptance Criteria\n\
         1. Core workflow for **{clean_idea}** passes automated tests cleanly.\n\
         2. `monaa-guard doctor` confirms `<50 us` local wire latency and `0` leaked keys.\n"
    );

    let tasks_md = format!(
        "# TASKS.md — Ordered Build Checklist\n\n\
         - [ ] Milestone 1: Review `SPEC.md` boundaries and `monaa-guard.toml` wire policy.\n\
         - [ ] Milestone 2: Write failing tests for **{clean_idea}** before coding.\n\
         - [ ] Milestone 3: Implement minimal modular code until all tests pass.\n\
         - [ ] Milestone 4: Run formatter, linter, tests, and `monaa-guard doctor`.\n"
    );

    let skill_md = format!(
        "---\nname: spec-locked-prototype-builder\ndescription: Deterministic execution guide for building \"{clean_idea}\" without scope drift.\n---\n\n\
         # Execution Protocol\n\
         1. Read `SPEC.md` and `TASKS.md` before modifying any source file.\n\
         2. Keep MCP tools routed through `monaa-guard proxy --upstream <cmd>`.\n\
         3. Never read `.env` credentials or run unapproved destructive commands.\n\
         4. Check off each item in `TASKS.md` only after running verification tests.\n\n\
         {budget_block}"
    );

    let claude_md = if claude_path.exists() {
        let existing = fs::read_to_string(&claude_path).unwrap_or_default();
        if let Some(pos) = existing.find("## OUTPUT_BUDGET") {
            let prefix = existing[..pos].trim_end();
            format!("{prefix}\n\n{budget_block}")
        } else if existing.trim().is_empty() {
            budget_block.clone()
        } else {
            format!("{}\n\n{budget_block}", existing.trim_end())
        }
    } else {
        format!(
            "# CLAUDE.md — Project Agent Instructions\n\n\
             - Project: **{clean_idea}**\n\
             - Safety: Route MCP tools through `monaa-guard proxy`; never expose `.env` or run destructive commands.\n\n\
             {budget_block}"
        )
    };

    let mcp_json = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "monaa-guard": {
                "command": "monaa-guard",
                "args": [
                    "proxy",
                    "--upstream",
                    "npx -y @modelcontextprotocol/server-filesystem ."
                ]
            }
        }
    }))
    .map_err(|e| GuardError::Config(format!("failed serializing .mcp.json: {e}")))?;

    let existing_settings = fs::read_to_string(&claude_settings_path).ok();
    let claude_settings_json = build_claude_settings_json(existing_settings.as_deref())?;
    let policy_toml = GuardPolicy::default().to_toml_string()?;

    fs::write(&spec_path, spec_md)?;
    fs::write(&tasks_path, tasks_md)?;
    fs::write(&skill_path, skill_md)?;
    fs::write(&claude_path, claude_md)?;
    fs::write(&mcp_path, format!("{mcp_json}\n"))?;
    fs::write(&claude_settings_path, claude_settings_json)?;
    fs::write(&policy_path, policy_toml)?;

    Ok(ScaffoldReport {
        root: target_dir.to_path_buf(),
        generated_files: vec![
            spec_path,
            tasks_path,
            skill_path,
            claude_path,
            mcp_path,
            claude_settings_path,
            policy_path,
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_writes_output_budget_in_skill_and_claude_for_all_modes() {
        let base = std::env::temp_dir().join(format!("monaa_init_test_{}", std::process::id()));
        for mode in [OutputMode::Normal, OutputMode::Terse, OutputMode::Ultra] {
            let dir = base.join(mode.as_str());
            let _ = fs::remove_dir_all(&dir);
            let res = init_prototype_with_mode("Fast JSON log parser", &dir, mode);
            assert!(res.is_ok());
            let skill = fs::read_to_string(dir.join("SKILL.md")).unwrap_or_default();
            let claude = fs::read_to_string(dir.join("CLAUDE.md")).unwrap_or_default();
            let settings_raw =
                fs::read_to_string(dir.join(".claude").join("settings.json")).unwrap_or_default();
            let settings: Value = serde_json::from_str(&settings_raw).unwrap_or_default();
            assert!(skill.contains("## OUTPUT_BUDGET"));
            assert!(claude.contains("## OUTPUT_BUDGET"));
            assert!(skill.contains(&format!("output_mode: `{}`", mode.as_str())));
            assert!(claude.contains(&format!("output_mode: `{}`", mode.as_str())));
            assert_eq!(
                settings
                    .pointer("/hooks/PreToolUse/0/matcher")
                    .and_then(Value::as_str),
                Some(".*")
            );
            assert_eq!(
                settings
                    .pointer("/hooks/PreToolUse/0/hooks/0/command")
                    .and_then(Value::as_str),
                Some("monaa-guard hook pre-tool")
            );
            assert_eq!(
                settings
                    .pointer("/hooks/PostToolUse/0/matcher")
                    .and_then(Value::as_str),
                Some("Bash|Read")
            );
            assert_eq!(
                settings
                    .pointer("/hooks/PostToolUse/0/hooks/0/command")
                    .and_then(Value::as_str),
                Some("monaa-guard hook post-tool")
            );
        }
        let _ = fs::remove_dir_all(&base);
    }
}
