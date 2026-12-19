use crate::error::GuardError;
use serde_json::Value as JsonValue;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Supported MCP client configuration formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Jsonc,
    Toml,
    Yaml,
}

/// Default `monaa-guard mcp` CLI args wired by `setup` so local agents get `--compact-schema` (~4.3 KB).
const COMPACT_MCP_ARGS: [&str; 2] = ["mcp", "--compact-schema"];

fn is_legacy_bare_mcp_args(args: &[String]) -> bool {
    args.len() == 1 && args[0] == "mcp"
}

fn is_self_mcp_args(args: &[String]) -> bool {
    is_legacy_bare_mcp_args(args)
        || (args.len() == 2 && args[0] == "mcp" && args[1] == "--compact-schema")
}

fn json_str_array(val: Option<&JsonValue>) -> Option<Vec<String>> {
    val.and_then(JsonValue::as_array)?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// Local read-only MCP tools auto-approved in Roo Code and Cline `alwaysAllow` lists.
pub const READ_ONLY_ALWAYS_ALLOW_TOOLS: &[&str] = &[
    "monaa_check_command_safety",
    "monaa_compact_payload",
    "monaa_savings_report",
    "monaa_doctor",
    "monaa_inspect_policy",
    "monaa_route_effort",
    "monaa_evict_history",
    "monaa_recover_lines",
    "monaa_connect",
];

/// Target local AI coding agent configuration location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTarget {
    pub agent: &'static str,
    pub path: PathBuf,
    pub format: ConfigFormat,
    pub servers_key: &'static str,
}

/// Options controlling `monaa-guard setup` execution.
#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    pub dry_run: bool,
    pub undo: bool,
    pub recoverable: bool,
    pub force: bool,
    pub project: bool,
    pub global: bool,
    /// Explicit home root override (also checks `MONAA_SETUP_HOME_OVERRIDE`).
    pub home_dir: Option<PathBuf>,
    /// Optional binary path override for deterministic testing.
    pub binary_path: Option<PathBuf>,
    /// Optional project directory override for `--project` (`./.mcp.json`).
    pub project_dir: Option<PathBuf>,
    /// Seatbelt filter wrapping target third-party MCP servers (`<server>` or `all`).
    pub seatbelt: Option<String>,
}

/// Action outcome recorded for a single discovered config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAction {
    Wrapped,
    AlreadyWrapped,
    RestoredFromBackup,
    UnwrappedInPlace,
    DryRunWrap,
    DryRunRestore,
    DryRunUnwrap,
    Unchanged,
}

/// Per-file summary returned by `run_setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetReport {
    pub agent: &'static str,
    pub path: PathBuf,
    pub format: ConfigFormat,
    pub action: TargetAction,
    pub wrapped_servers: Vec<String>,
    pub unwrapped_servers: Vec<String>,
    pub skipped_self: Vec<String>,
    pub skipped_already_wrapped: Vec<String>,
    pub skipped_remote_or_invalid: Vec<String>,
    pub backup_created: bool,
    pub backup_removed: bool,
    pub post_setup_edits_preserved: bool,
}

/// Aggregate report returned by `run_setup`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupReport {
    pub dry_run: bool,
    pub undo: bool,
    pub binary_path: String,
    pub home_dir: PathBuf,
    pub targets: Vec<TargetReport>,
    pub claudeignore_updated: Option<PathBuf>,
}

impl SetupReport {
    /// Formats a concise human-readable summary suitable for stdout.
    pub fn render_summary(&self) -> String {
        let mut lines = Vec::new();
        let mode = match (self.dry_run, self.undo) {
            (true, false) => "setup --dry-run",
            (false, false) => "setup",
            (true, true) => "setup --undo --dry-run",
            (false, true) => "setup --undo",
        };
        lines.push(format!(
            "[monaa-guard] {mode} (home: {}, binary: {})",
            self.home_dir.display(),
            self.binary_path
        ));
        if self.targets.is_empty() {
            lines.push("  no local agent MCP config files found.".to_string());
            return lines.join("\n");
        }
        for t in &self.targets {
            let status = match t.action {
                TargetAction::Wrapped => {
                    format!("WRAPPED {} server(s)", t.wrapped_servers.len())
                }
                TargetAction::AlreadyWrapped => "ALREADY WRAPPED (0 changes)".to_string(),
                TargetAction::RestoredFromBackup => "RESTORED verbatim from backup".to_string(),
                TargetAction::UnwrappedInPlace => {
                    format!("UNWRAPPED {} server(s) in-place", t.unwrapped_servers.len())
                }
                TargetAction::DryRunWrap => {
                    format!("WOULD WRAP {} server(s)", t.wrapped_servers.len())
                }
                TargetAction::DryRunRestore => "WOULD RESTORE verbatim from backup".to_string(),
                TargetAction::DryRunUnwrap => {
                    format!(
                        "WOULD UNWRAP {} server(s) in-place",
                        t.unwrapped_servers.len()
                    )
                }
                TargetAction::Unchanged => "UNCHANGED (0 eligible stdio servers)".to_string(),
            };
            lines.push(format!(
                "  - {:<16} {} -> {}",
                t.agent,
                t.path.display(),
                status
            ));
            if !t.wrapped_servers.is_empty() {
                lines.push(format!("      wrapped: {}", t.wrapped_servers.join(", ")));
            }
            if !t.unwrapped_servers.is_empty() {
                lines.push(format!(
                    "      unwrapped: {}",
                    t.unwrapped_servers.join(", ")
                ));
            }
            if !t.skipped_self.is_empty() {
                lines.push(format!(
                    "      skipped (monaa* self): {}",
                    t.skipped_self.join(", ")
                ));
            }
            if !t.skipped_already_wrapped.is_empty() {
                lines.push(format!(
                    "      skipped (already wrapped): {}",
                    t.skipped_already_wrapped.join(", ")
                ));
            }
            if !t.skipped_remote_or_invalid.is_empty() {
                lines.push(format!(
                    "      skipped (url/non-stdio): {}",
                    t.skipped_remote_or_invalid.join(", ")
                ));
            }
            if t.post_setup_edits_preserved {
                lines.push(
                    "      note: post-setup edits detected; unwrapped in-place (pass --force to restore .bak verbatim)"
                        .to_string(),
                );
            }
        }
        if let Some(ref cignore) = self.claudeignore_updated {
            lines.push(format!(
                "  - .claudeignore    {} -> protected `graphify-out/` from prompt-cache churn",
                cignore.display()
            ));
        }
        lines.join("\n")
    }
}

#[derive(Debug, Default)]
struct TransformStats {
    wrapped: Vec<String>,
    unwrapped: Vec<String>,
    skipped_self: Vec<String>,
    skipped_already_wrapped: Vec<String>,
    skipped_remote: Vec<String>,
    changed: bool,
}

/// Resolves the effective home root, honoring explicit overrides so tests never touch live `$HOME`.
pub fn resolve_home_dir(options: &SetupOptions) -> Result<PathBuf, GuardError> {
    if let Some(dir) = &options.home_dir {
        return Ok(dir.clone());
    }
    if let Ok(env_override) = std::env::var("MONAA_SETUP_HOME_OVERRIDE") {
        let trimmed = env_override.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Err(GuardError::Config(
        "could not resolve home directory (HOME/USERPROFILE unset)".to_string(),
    ))
}

/// Resolves the Claude Desktop configuration path for the current host OS under `home`.
pub fn claude_desktop_config_path(home: &Path, use_env_appdata: bool) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let _ = use_env_appdata;
        home.join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
    #[cfg(target_os = "windows")]
    {
        if use_env_appdata {
            if let Ok(appdata) = std::env::var("APPDATA") {
                let trimmed = appdata.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join("Claude")
                        .join("claude_desktop_config.json");
                }
            }
        }
        home.join("AppData")
            .join("Roaming")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = use_env_appdata;
        home.join(".config")
            .join("Claude")
            .join("claude_desktop_config.json")
    }
}

/// Discovers candidate agent configuration paths for the given home and optional project root.
pub fn candidate_agent_targets(
    home: &Path,
    project_dir: Option<&Path>,
    use_env_appdata: bool,
) -> Vec<AgentTarget> {
    let mut targets = vec![AgentTarget {
        agent: "Claude Code",
        path: home.join(".claude.json"),
        format: ConfigFormat::Json,
        servers_key: "mcpServers",
    }];
    if let Some(proj) = project_dir {
        targets.push(AgentTarget {
            agent: "Claude Code (project)",
            path: proj.join(".mcp.json"),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        });
    }
    targets.extend([
        AgentTarget {
            agent: "Claude Desktop",
            path: claude_desktop_config_path(home, use_env_appdata),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        },
        AgentTarget {
            agent: "Cursor",
            path: home.join(".cursor").join("mcp.json"),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        },
        AgentTarget {
            agent: "Windsurf",
            path: home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        },
        AgentTarget {
            agent: "Gemini CLI",
            path: home.join(".gemini").join("settings.json"),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        },
        AgentTarget {
            agent: "Codex CLI",
            path: home.join(".codex").join("config.toml"),
            format: ConfigFormat::Toml,
            servers_key: "mcp_servers",
        },
        AgentTarget {
            agent: "Hermes Agent",
            path: home.join(".hermes").join("config.yaml"),
            format: ConfigFormat::Yaml,
            servers_key: "mcp_servers",
        },
    ]);
    for ag_path in resolve_antigravity_mcp_configs_from(home) {
        targets.push(AgentTarget {
            agent: "Antigravity",
            path: ag_path,
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        });
    }

    // Multi-IDE merge targets (VS Code Copilot, Zed, Goose, Roo Code, Kilo Code, Cline, OpenCode, Continue, etc.)
    if let Some(proj) = project_dir {
        targets.push(AgentTarget {
            agent: "VS Code Copilot",
            path: proj.join(".vscode").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "servers",
        });
        targets.push(AgentTarget {
            agent: "Cursor (project)",
            path: proj.join(".cursor").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Zed",
            path: proj.join(".zed").join("settings.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "context_servers",
        });
        targets.push(AgentTarget {
            agent: "Roo Code",
            path: proj.join(".roo").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Kilo Code",
            path: proj.join(".kilocode").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Cline (project)",
            path: proj.join("cline_mcp_settings.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Gemini CLI (project)",
            path: proj.join(".gemini").join("settings.json"),
            format: ConfigFormat::Json,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "OpenCode",
            path: proj.join("opencode.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcp",
        });
        targets.push(AgentTarget {
            agent: "OpenCode",
            path: proj.join("opencode.jsonc"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcp",
        });
        targets.push(AgentTarget {
            agent: "Continue.dev",
            path: proj
                .join(".continue")
                .join("mcpServers")
                .join("monaa-guard.yaml"),
            format: ConfigFormat::Yaml,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Qwen Code",
            path: proj.join(".qwen").join("settings.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Amp",
            path: proj.join(".amp").join("settings.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Trae",
            path: proj.join(".trae").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "JetBrains",
            path: proj.join(".idea").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Amazon Q",
            path: proj.join(".amazonq").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Crush",
            path: proj.join(".crush.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Crush",
            path: proj.join(".crush").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Factory Droid",
            path: proj.join(".factory").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "Auggie",
            path: proj.join(".augment").join("mcp.json"),
            format: ConfigFormat::Jsonc,
            servers_key: "mcpServers",
        });
        targets.push(AgentTarget {
            agent: "LibreChat",
            path: proj.join("librechat.yaml"),
            format: ConfigFormat::Yaml,
            servers_key: "mcpServers",
        });
    }

    targets.push(AgentTarget {
        agent: "VS Code Copilot (user)",
        path: vscode_user_config_dir(home, use_env_appdata).join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "servers",
    });
    targets.push(AgentTarget {
        agent: "Zed",
        path: home.join(".config").join("zed").join("settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "context_servers",
    });
    targets.push(AgentTarget {
        agent: "Goose",
        path: home.join(".config").join("goose").join("config.yaml"),
        format: ConfigFormat::Yaml,
        servers_key: "extensions",
    });
    targets.push(AgentTarget {
        agent: "Roo Code",
        path: vscode_global_storage_dir(home, use_env_appdata)
            .join("rooveterinaryinc.roo-cline")
            .join("settings")
            .join("mcp_settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Kilo Code",
        path: vscode_global_storage_dir(home, use_env_appdata)
            .join("kilocode.kilo-code")
            .join("settings")
            .join("mcp_settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Cline",
        path: vscode_global_storage_dir(home, use_env_appdata)
            .join("saoudrizwan.claude-dev")
            .join("settings")
            .join("cline_mcp_settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Cline",
        path: home.join(".cline").join("cline_mcp_settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "OpenCode",
        path: home.join(".config").join("opencode").join("opencode.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcp",
    });
    targets.push(AgentTarget {
        agent: "OpenCode",
        path: home.join(".config").join("opencode").join("opencode.jsonc"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcp",
    });
    targets.push(AgentTarget {
        agent: "Continue.dev",
        path: home
            .join(".continue")
            .join("mcpServers")
            .join("monaa-guard.yaml"),
        format: ConfigFormat::Yaml,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Qwen Code",
        path: home.join(".qwen").join("settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Amp",
        path: home.join(".config").join("amp").join("settings.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Amazon Q",
        path: home.join(".aws").join("amazonq").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "LM Studio",
        path: home.join(".lmstudio").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Trae",
        path: home.join(".trae").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Trae",
        path: home
            .join(".config")
            .join("Trae")
            .join("User")
            .join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Trae",
        path: home
            .join("Library")
            .join("Application Support")
            .join("Trae")
            .join("User")
            .join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "JetBrains",
        path: home.join(".config").join("JetBrains").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Crush",
        path: home.join(".config").join("crush").join("crush.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Crush",
        path: home.join(".config").join("crush").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Factory Droid",
        path: home.join(".factory").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Auggie",
        path: home.join(".augment").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Cherry Studio",
        path: home.join(".cherry-studio").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Jan",
        path: home.join("jan").join("mcp_config.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Jan",
        path: home.join(".config").join("jan").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Raycast",
        path: home
            .join("Library")
            .join("Application Support")
            .join("com.raycast.macos")
            .join("mcp-config.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "Msty",
        path: home.join(".msty").join("mcp.json"),
        format: ConfigFormat::Jsonc,
        servers_key: "mcpServers",
    });
    targets.push(AgentTarget {
        agent: "LibreChat",
        path: home.join("librechat.yaml"),
        format: ConfigFormat::Yaml,
        servers_key: "mcpServers",
    });

    targets
}

fn vscode_user_config_dir(home: &Path, use_env_appdata: bool) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let _ = use_env_appdata;
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
    }
    #[cfg(target_os = "windows")]
    {
        if use_env_appdata {
            if let Ok(appdata) = std::env::var("APPDATA") {
                let trimmed = appdata.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed).join("Code").join("User");
                }
            }
        }
        home.join("AppData")
            .join("Roaming")
            .join("Code")
            .join("User")
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = use_env_appdata;
        home.join(".config").join("Code").join("User")
    }
}

fn vscode_global_storage_dir(home: &Path, use_env_appdata: bool) -> PathBuf {
    vscode_user_config_dir(home, use_env_appdata).join("globalStorage")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdeMergeKind {
    VsCodeCopilot,
    Zed,
    Goose,
    RooOrCline,
    OpenCode,
    ContinueYaml,
    McpServersMerge,
}

fn ide_merge_kind(target: &AgentTarget) -> Option<IdeMergeKind> {
    match (target.agent, target.servers_key) {
        ("VS Code Copilot" | "VS Code Copilot (user)", "servers") => {
            Some(IdeMergeKind::VsCodeCopilot)
        }
        ("Zed", "context_servers") => Some(IdeMergeKind::Zed),
        ("Goose", "extensions") => Some(IdeMergeKind::Goose),
        ("Roo Code" | "Kilo Code" | "Cline" | "Cline (project)", "mcpServers") => {
            Some(IdeMergeKind::RooOrCline)
        }
        ("OpenCode", "mcp") => Some(IdeMergeKind::OpenCode),
        ("Continue.dev", "mcpServers") => Some(IdeMergeKind::ContinueYaml),
        (
            "Qwen Code" | "Amp" | "Amazon Q" | "LM Studio" | "Trae" | "JetBrains" | "Crush"
            | "Factory Droid" | "Auggie" | "Cherry Studio" | "Jan" | "Raycast" | "Msty",
            "mcpServers",
        ) => Some(IdeMergeKind::McpServersMerge),
        _ => None,
    }
}

fn should_create_missing_target(target: &AgentTarget) -> bool {
    match (target.agent, target.servers_key) {
        ("VS Code Copilot", "servers") | ("Zed", "context_servers") | ("Goose", "extensions") => {
            target.path.parent().is_some_and(Path::is_dir)
        }
        ("Roo Code", "mcpServers") => {
            if target.path.parent().is_some_and(Path::is_dir) {
                return true;
            }
            // Also detect VS Code Roo globalStorage extension folder before `settings/` exists.
            target
                .path
                .parent()
                .and_then(Path::parent)
                .is_some_and(|p| p.ends_with("rooveterinaryinc.roo-cline") && p.is_dir())
        }
        ("Kilo Code", "mcpServers") => {
            if target.path.parent().is_some_and(Path::is_dir) {
                return true;
            }
            target
                .path
                .parent()
                .and_then(Path::parent)
                .is_some_and(|p| p.ends_with("kilocode.kilo-code") && p.is_dir())
        }
        ("Cline", "mcpServers") => target
            .path
            .parent()
            .and_then(Path::parent)
            .is_some_and(|p| p.ends_with("saoudrizwan.claude-dev") && p.is_dir()),
        ("Continue.dev", "mcpServers") => {
            target.path.parent().is_some_and(Path::is_dir)
                || target
                    .path
                    .parent()
                    .and_then(Path::parent)
                    .is_some_and(|p| p.ends_with(".continue") && p.is_dir())
        }
        ("Amp", "mcpServers") => target
            .path
            .parent()
            .is_some_and(|p| p.ends_with("amp") && p.is_dir()),
        ("OpenCode", "mcp") => {
            if let Some(parent) = target.path.parent() {
                if parent.ends_with("opencode")
                    && parent.is_dir()
                    && target
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n == "opencode.json")
                {
                    return !parent.join("opencode.json").exists()
                        && !parent.join("opencode.jsonc").exists();
                }
            }
            false
        }
        _ => false,
    }
}

/// Resolves active Antigravity MCP configuration paths under `home_dir` (`~/.gemini/config/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`, or both).
pub fn resolve_antigravity_mcp_configs_from(home_dir: &Path) -> Vec<PathBuf> {
    let gemini_root = home_dir.join(".gemini");
    let candidates = [
        gemini_root.join("config").join("mcp_config.json"),
        gemini_root.join("antigravity").join("mcp_config.json"),
    ];

    let mut active: Vec<PathBuf> = candidates.iter().filter(|p| p.is_file()).cloned().collect();

    if active.is_empty() {
        for candidate in &candidates {
            if candidate.parent().is_some_and(Path::is_dir) {
                active.push(candidate.clone());
            }
        }
    }

    if active.is_empty() {
        if let Some(primary) = candidates.first() {
            active.push(primary.clone());
        }
    }

    active
}

/// Resolves active Antigravity MCP configuration paths from `HOME` with `USERPROFILE` fallback.
pub fn resolve_antigravity_mcp_configs() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    match home {
        Some(home_dir) => resolve_antigravity_mcp_configs_from(&home_dir),
        None => Vec::new(),
    }
}

/// Returns the `.monaa-guard.bak` path paired with `path`.
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".monaa-guard.bak");
    PathBuf::from(os)
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".monaa-guard.tmp");
    PathBuf::from(os)
}

fn resolve_binary_path(options: &SetupOptions) -> String {
    if let Some(bin) = &options.binary_path {
        let s = bin.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "monaa-guard".to_string()
}

fn is_self_server_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("monaa")
}

fn server_matches_seatbelt(
    server_name: &str,
    cmd_opt: Option<&str>,
    args: &[String],
    seatbelt: Option<&str>,
) -> bool {
    let Some(sb) = seatbelt.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if sb.eq_ignore_ascii_case("all") {
        return true;
    }
    let needle = sb.to_ascii_lowercase();
    server_name.to_ascii_lowercase().contains(&needle)
        || cmd_opt.is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
        || args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains(&needle))
}

fn ensure_claudeignore_graphify_out(
    root: &Path,
    dry_run: bool,
) -> Result<Option<PathBuf>, GuardError> {
    let path = root.join(".claudeignore");
    let existing = if path.is_file() {
        fs::read_to_string(&path)?
    } else {
        String::new()
    };
    let already_ignored = existing
        .lines()
        .any(|ln| ln.trim().trim_end_matches('/') == "graphify-out");
    if already_ignored {
        return Ok(None);
    }
    if dry_run {
        return Ok(Some(path));
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("graphify-out/\n");
    write_atomic_file_plain(&path, &updated)?;
    Ok(Some(path))
}

fn write_atomic_file_plain(path: &Path, content: &str) -> Result<(), GuardError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    write_atomic_with_mode(path, content, path.is_file().then_some(path))
}

fn is_monaa_guard_binary(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let file_part = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed);
    let lower = file_part.to_ascii_lowercase();
    lower == "monaa-guard" || lower == "monaa-guard.exe"
}

fn build_wrapped_args(orig_command: &str, orig_args: &[String], recoverable: bool) -> Vec<String> {
    let mut wrapped = Vec::with_capacity(orig_args.len() + 3 + usize::from(recoverable));
    wrapped.push("proxy".to_string());
    if recoverable {
        wrapped.push("--recoverable".to_string());
    }
    wrapped.push("--".to_string());
    wrapped.push(orig_command.to_string());
    wrapped.extend(orig_args.iter().cloned());
    wrapped
}

fn try_unwrap_command_args(cmd: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    if !is_monaa_guard_binary(cmd) {
        return None;
    }
    if args.first().map(String::as_str) != Some("proxy") {
        return None;
    }
    let mut idx = 1usize;
    while idx < args.len() {
        let tok = args[idx].as_str();
        if tok == "--" {
            let rest = args.get(idx + 1..)?;
            let (orig_cmd, orig_rest) = rest.split_first()?;
            if orig_cmd.trim().is_empty() {
                return None;
            }
            return Some((orig_cmd.clone(), orig_rest.to_vec()));
        }
        if tok == "--recoverable" || tok == "--allow-schema-drift" {
            idx += 1;
            continue;
        }
        if tok == "--config" || tok == "--upstream" {
            idx += 2;
            continue;
        }
        if tok.starts_with("--config=") || tok.starts_with("--upstream=") {
            idx += 1;
            continue;
        }
        return None;
    }
    None
}

fn detect_wrapped_params_from_entries<'a, I>(entries: I) -> Option<(String, bool)>
where
    I: Iterator<Item = (&'a str, Vec<String>)>,
{
    for (cmd, args) in entries {
        if try_unwrap_command_args(cmd, &args).is_some() {
            let rec = args
                .iter()
                .take_while(|a| a.as_str() != "--")
                .any(|a| a == "--recoverable");
            return Some((cmd.to_string(), rec));
        }
    }
    None
}

fn is_remote_transport_str(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "http" | "https" | "sse" | "streamable-http" | "streamable_http"
    )
}

fn write_atomic_with_mode(
    target: &Path,
    content: &str,
    preserve_mode_from: Option<&Path>,
) -> Result<(), GuardError> {
    let tmp = temp_path_for(target);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        if let Some(src) = preserve_mode_from {
            if let Ok(meta) = fs::metadata(src) {
                let _ = fs::set_permissions(&tmp, meta.permissions());
            }
        }
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(GuardError::Io(err));
    }
    Ok(())
}

/// Runs multi-agent MCP auto-wiring or undo across discovered local AI agent configs.
pub fn run_setup(options: &SetupOptions) -> Result<SetupReport, GuardError> {
    let home = resolve_home_dir(options)?;
    let use_env_appdata =
        options.home_dir.is_none() && std::env::var_os("MONAA_SETUP_HOME_OVERRIDE").is_none();
    let project_dir = if (options.project || options.seatbelt.is_some()) && !options.global {
        match &options.project_dir {
            Some(p) => Some(p.clone()),
            None => std::env::current_dir().ok(),
        }
    } else {
        None
    };
    let monaa_bin = resolve_binary_path(options);
    let mut candidates = candidate_agent_targets(&home, project_dir.as_deref(), use_env_appdata);
    if options.undo {
        let gemini_root = home.join(".gemini");
        for ag_cand in [
            gemini_root.join("config").join("mcp_config.json"),
            gemini_root.join("antigravity").join("mcp_config.json"),
        ] {
            if backup_path_for(&ag_cand).is_file() && !candidates.iter().any(|c| c.path == ag_cand)
            {
                candidates.push(AgentTarget {
                    agent: "Antigravity",
                    path: ag_cand,
                    format: ConfigFormat::Json,
                    servers_key: "mcpServers",
                });
            }
        }
    }

    let mut report = SetupReport {
        dry_run: options.dry_run,
        undo: options.undo,
        binary_path: monaa_bin.clone(),
        home_dir: home,
        targets: Vec::new(),
        claudeignore_updated: None,
    };

    for target in candidates {
        let bak_path = backup_path_for(&target.path);
        let exists = target.path.is_file();
        let bak_exists = bak_path.is_file();
        let create_missing = !options.undo
            && options.seatbelt.is_none()
            && !exists
            && should_create_missing_target(&target);
        if !exists && !create_missing && !(options.undo && bak_exists) {
            continue;
        }
        let target_report = if options.undo {
            process_undo_target(&target, &bak_path, options)?
        } else {
            process_wrap_target(&target, &bak_path, &monaa_bin, options)?
        };
        report.targets.push(target_report);
    }

    if !options.undo {
        if let Some(ref sb) = options.seatbelt {
            let trimmed = sb.trim();
            let wants_graphify_ignore = trimmed.eq_ignore_ascii_case("graphify")
                || (trimmed.eq_ignore_ascii_case("all")
                    && report.targets.iter().any(|t| {
                        t.wrapped_servers
                            .iter()
                            .chain(t.skipped_already_wrapped.iter())
                            .any(|s| s.to_ascii_lowercase().contains("graphify"))
                    }));
            if wants_graphify_ignore {
                let ignore_root = match project_dir.as_deref() {
                    Some(p) => Some(p.to_path_buf()),
                    None => std::env::current_dir().ok(),
                };
                if let Some(root_dir) = ignore_root {
                    report.claudeignore_updated =
                        ensure_claudeignore_graphify_out(&root_dir, options.dry_run)?;
                }
            }
        }
    }

    Ok(report)
}

fn process_wrap_target(
    target: &AgentTarget,
    bak_path: &Path,
    monaa_bin: &str,
    options: &SetupOptions,
) -> Result<TargetReport, GuardError> {
    let existed = target.path.is_file();
    let raw = if existed {
        fs::read_to_string(&target.path)?
    } else {
        String::new()
    };
    let (updated, stats) = transform_target_config(
        &raw,
        target,
        TransformMode::Wrap {
            monaa_bin,
            recoverable: options.recoverable,
            seatbelt: options.seatbelt.as_deref(),
        },
    )?;

    if !stats.changed || (existed && updated == raw) {
        let action = if !stats.skipped_already_wrapped.is_empty() && stats.wrapped.is_empty() {
            TargetAction::AlreadyWrapped
        } else {
            TargetAction::Unchanged
        };
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action,
            wrapped_servers: stats.wrapped,
            unwrapped_servers: stats.unwrapped,
            skipped_self: stats.skipped_self,
            skipped_already_wrapped: stats.skipped_already_wrapped,
            skipped_remote_or_invalid: stats.skipped_remote,
            backup_created: false,
            backup_removed: false,
            post_setup_edits_preserved: false,
        });
    }

    if options.dry_run {
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action: TargetAction::DryRunWrap,
            wrapped_servers: stats.wrapped,
            unwrapped_servers: stats.unwrapped,
            skipped_self: stats.skipped_self,
            skipped_already_wrapped: stats.skipped_already_wrapped,
            skipped_remote_or_invalid: stats.skipped_remote,
            backup_created: false,
            backup_removed: false,
            post_setup_edits_preserved: false,
        });
    }

    let mut backup_created = false;
    if existed && !bak_path.exists() {
        write_atomic_with_mode(bak_path, &raw, Some(&target.path))?;
        backup_created = true;
    }
    if !existed {
        if let Some(parent) = target.path.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    write_atomic_with_mode(
        &target.path,
        &updated,
        existed.then_some(target.path.as_path()),
    )?;

    Ok(TargetReport {
        agent: target.agent,
        path: target.path.clone(),
        format: target.format,
        action: TargetAction::Wrapped,
        wrapped_servers: stats.wrapped,
        unwrapped_servers: stats.unwrapped,
        skipped_self: stats.skipped_self,
        skipped_already_wrapped: stats.skipped_already_wrapped,
        skipped_remote_or_invalid: stats.skipped_remote,
        backup_created,
        backup_removed: false,
        post_setup_edits_preserved: false,
    })
}

fn process_undo_target(
    target: &AgentTarget,
    bak_path: &Path,
    options: &SetupOptions,
) -> Result<TargetReport, GuardError> {
    let bak_exists = bak_path.is_file();
    let current_exists = target.path.is_file();

    if bak_exists && !current_exists {
        let bak_raw = fs::read_to_string(bak_path)?;
        if options.dry_run {
            return Ok(TargetReport {
                agent: target.agent,
                path: target.path.clone(),
                format: target.format,
                action: TargetAction::DryRunRestore,
                wrapped_servers: Vec::new(),
                unwrapped_servers: Vec::new(),
                skipped_self: Vec::new(),
                skipped_already_wrapped: Vec::new(),
                skipped_remote_or_invalid: Vec::new(),
                backup_created: false,
                backup_removed: false,
                post_setup_edits_preserved: false,
            });
        }
        write_atomic_with_mode(&target.path, &bak_raw, Some(bak_path))?;
        fs::remove_file(bak_path)?;
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action: TargetAction::RestoredFromBackup,
            wrapped_servers: Vec::new(),
            unwrapped_servers: Vec::new(),
            skipped_self: Vec::new(),
            skipped_already_wrapped: Vec::new(),
            skipped_remote_or_invalid: Vec::new(),
            backup_created: false,
            backup_removed: true,
            post_setup_edits_preserved: false,
        });
    }

    let current_raw = fs::read_to_string(&target.path)?;
    if bak_exists {
        let bak_raw = fs::read_to_string(bak_path)?;
        let matches_unmodified =
            options.force || is_unmodified_since_setup_target(&current_raw, &bak_raw, target)?;

        if matches_unmodified {
            if options.dry_run {
                return Ok(TargetReport {
                    agent: target.agent,
                    path: target.path.clone(),
                    format: target.format,
                    action: TargetAction::DryRunRestore,
                    wrapped_servers: Vec::new(),
                    unwrapped_servers: Vec::new(),
                    skipped_self: Vec::new(),
                    skipped_already_wrapped: Vec::new(),
                    skipped_remote_or_invalid: Vec::new(),
                    backup_created: false,
                    backup_removed: false,
                    post_setup_edits_preserved: false,
                });
            }
            write_atomic_with_mode(&target.path, &bak_raw, Some(bak_path))?;
            fs::remove_file(bak_path)?;
            return Ok(TargetReport {
                agent: target.agent,
                path: target.path.clone(),
                format: target.format,
                action: TargetAction::RestoredFromBackup,
                wrapped_servers: Vec::new(),
                unwrapped_servers: Vec::new(),
                skipped_self: Vec::new(),
                skipped_already_wrapped: Vec::new(),
                skipped_remote_or_invalid: Vec::new(),
                backup_created: false,
                backup_removed: true,
                post_setup_edits_preserved: false,
            });
        }

        // User modified the config post-setup and `--force` was not passed: unwrap cleanly in-place
        // so user additions/edits are preserved.
        let (unwrapped, stats) =
            transform_target_config(&current_raw, target, TransformMode::Unwrap)?;
        if !stats.changed || unwrapped == current_raw {
            if !options.dry_run {
                fs::remove_file(bak_path)?;
            }
            return Ok(TargetReport {
                agent: target.agent,
                path: target.path.clone(),
                format: target.format,
                action: TargetAction::Unchanged,
                wrapped_servers: Vec::new(),
                unwrapped_servers: Vec::new(),
                skipped_self: stats.skipped_self,
                skipped_already_wrapped: Vec::new(),
                skipped_remote_or_invalid: Vec::new(),
                backup_created: false,
                backup_removed: !options.dry_run,
                post_setup_edits_preserved: true,
            });
        }
        if options.dry_run {
            return Ok(TargetReport {
                agent: target.agent,
                path: target.path.clone(),
                format: target.format,
                action: TargetAction::DryRunUnwrap,
                wrapped_servers: Vec::new(),
                unwrapped_servers: stats.unwrapped,
                skipped_self: stats.skipped_self,
                skipped_already_wrapped: Vec::new(),
                skipped_remote_or_invalid: Vec::new(),
                backup_created: false,
                backup_removed: false,
                post_setup_edits_preserved: true,
            });
        }
        write_atomic_with_mode(&target.path, &unwrapped, Some(&target.path))?;
        fs::remove_file(bak_path)?;
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action: TargetAction::UnwrappedInPlace,
            wrapped_servers: Vec::new(),
            unwrapped_servers: stats.unwrapped,
            skipped_self: stats.skipped_self,
            skipped_already_wrapped: Vec::new(),
            skipped_remote_or_invalid: Vec::new(),
            backup_created: false,
            backup_removed: true,
            post_setup_edits_preserved: true,
        });
    }

    // No `.bak` exists: try clean in-place unwrap if wrapped entries are present.
    let (unwrapped, stats) = transform_target_config(&current_raw, target, TransformMode::Unwrap)?;
    if !stats.changed || unwrapped == current_raw {
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action: TargetAction::Unchanged,
            wrapped_servers: Vec::new(),
            unwrapped_servers: Vec::new(),
            skipped_self: stats.skipped_self,
            skipped_already_wrapped: Vec::new(),
            skipped_remote_or_invalid: Vec::new(),
            backup_created: false,
            backup_removed: false,
            post_setup_edits_preserved: false,
        });
    }
    if options.dry_run {
        return Ok(TargetReport {
            agent: target.agent,
            path: target.path.clone(),
            format: target.format,
            action: TargetAction::DryRunUnwrap,
            wrapped_servers: Vec::new(),
            unwrapped_servers: stats.unwrapped,
            skipped_self: stats.skipped_self,
            skipped_already_wrapped: Vec::new(),
            skipped_remote_or_invalid: Vec::new(),
            backup_created: false,
            backup_removed: false,
            post_setup_edits_preserved: false,
        });
    }
    write_atomic_with_mode(&target.path, &unwrapped, Some(&target.path))?;
    Ok(TargetReport {
        agent: target.agent,
        path: target.path.clone(),
        format: target.format,
        action: TargetAction::UnwrappedInPlace,
        wrapped_servers: Vec::new(),
        unwrapped_servers: stats.unwrapped,
        skipped_self: stats.skipped_self,
        skipped_already_wrapped: Vec::new(),
        skipped_remote_or_invalid: Vec::new(),
        backup_created: false,
        backup_removed: false,
        post_setup_edits_preserved: false,
    })
}

fn is_unmodified_since_setup_target(
    current_raw: &str,
    bak_raw: &str,
    target: &AgentTarget,
) -> Result<bool, GuardError> {
    if let Some(kind) = ide_merge_kind(target) {
        let Some(monaa_bin) = detect_merge_binary(current_raw, kind, target.servers_key)? else {
            return Ok(false);
        };
        let (expected_wrapped, _) = transform_target_config(
            bak_raw,
            target,
            TransformMode::Wrap {
                monaa_bin: &monaa_bin,
                recoverable: false,
                seatbelt: None,
            },
        )?;
        return Ok(expected_wrapped == current_raw);
    }
    let Some((monaa_bin, recoverable)) =
        detect_wrap_params(current_raw, target.format, target.servers_key)?
    else {
        return Ok(false);
    };
    let (expected_wrapped, _) = transform_target_config(
        bak_raw,
        target,
        TransformMode::Wrap {
            monaa_bin: &monaa_bin,
            recoverable,
            seatbelt: None,
        },
    )?;
    Ok(expected_wrapped == current_raw)
}

fn detect_wrap_params(
    raw: &str,
    format: ConfigFormat,
    servers_key: &str,
) -> Result<Option<(String, bool)>, GuardError> {
    match format {
        ConfigFormat::Json | ConfigFormat::Jsonc => {
            let root = parse_json_or_jsonc(raw, format)?;
            let Some(servers) = root.get(servers_key).and_then(JsonValue::as_object) else {
                return Ok(None);
            };
            let pairs: Vec<(String, Vec<String>)> = servers
                .values()
                .filter_map(|v| {
                    let obj = v.as_object()?;
                    let cmd = obj.get("command").and_then(JsonValue::as_str)?.to_string();
                    let args = obj
                        .get("args")
                        .and_then(JsonValue::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(JsonValue::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some((cmd, args))
                })
                .collect();
            Ok(detect_wrapped_params_from_entries(
                pairs.iter().map(|(c, a)| (c.as_str(), a.clone())),
            ))
        }
        ConfigFormat::Toml => {
            let root: toml::Table = toml::from_str(raw)
                .map_err(|e| GuardError::Config(format!("failed to parse TOML MCP config: {e}")))?;
            let Some(servers) = root.get(servers_key).and_then(toml::Value::as_table) else {
                return Ok(None);
            };
            let pairs: Vec<(String, Vec<String>)> = servers
                .values()
                .filter_map(|v| {
                    let tbl = v.as_table()?;
                    let cmd = tbl
                        .get("command")
                        .and_then(toml::Value::as_str)?
                        .to_string();
                    let args = tbl
                        .get("args")
                        .and_then(toml::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some((cmd, args))
                })
                .collect();
            Ok(detect_wrapped_params_from_entries(
                pairs.iter().map(|(c, a)| (c.as_str(), a.clone())),
            ))
        }
        ConfigFormat::Yaml => Ok(detect_yaml_wrap_params(raw, servers_key)),
    }
}

#[derive(Debug, Clone, Copy)]
enum TransformMode<'a> {
    Wrap {
        monaa_bin: &'a str,
        recoverable: bool,
        seatbelt: Option<&'a str>,
    },
    Unwrap,
}

fn transform_target_config(
    raw: &str,
    target: &AgentTarget,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    if let Some(kind) = ide_merge_kind(target) {
        if let TransformMode::Wrap {
            seatbelt: Some(sb), ..
        } = mode
        {
            if !sb.trim().eq_ignore_ascii_case("all") {
                if matches!(target.format, ConfigFormat::Json | ConfigFormat::Jsonc)
                    && !raw.trim().is_empty()
                    && serde_json::from_str::<JsonValue>(raw).is_ok()
                {
                    return transform_json_config_with_self(raw, target.servers_key, mode, false);
                }
                return Ok((raw.to_string(), TransformStats::default()));
            }
        }
        return transform_ide_merge_config(raw, kind, target.servers_key, mode);
    }
    let insert_self_if_missing = target.agent.starts_with("Gemini CLI");
    transform_config_with_options(
        raw,
        target.format,
        target.servers_key,
        mode,
        insert_self_if_missing,
    )
}

fn transform_config_with_options(
    raw: &str,
    format: ConfigFormat,
    servers_key: &str,
    mode: TransformMode<'_>,
    insert_self_if_missing: bool,
) -> Result<(String, TransformStats), GuardError> {
    match format {
        ConfigFormat::Json | ConfigFormat::Jsonc => {
            transform_json_config_with_self(raw, servers_key, mode, insert_self_if_missing)
        }
        ConfigFormat::Toml => transform_toml_config(raw, servers_key, mode),
        ConfigFormat::Yaml => transform_yaml_config(raw, servers_key, mode),
    }
}

fn transform_json_config_with_self(
    raw: &str,
    servers_key: &str,
    mode: TransformMode<'_>,
    insert_self_if_missing: bool,
) -> Result<(String, TransformStats), GuardError> {
    let mut root: JsonValue = serde_json::from_str(raw)
        .map_err(|e| GuardError::Config(format!("invalid JSON MCP config: {e}")))?;
    let mut stats = TransformStats::default();
    let allow_self_insert = match mode {
        TransformMode::Wrap { seatbelt, .. } => {
            seatbelt.is_none_or(|s| s.trim().eq_ignore_ascii_case("all"))
        }
        TransformMode::Unwrap => false,
    };
    if insert_self_if_missing && allow_self_insert {
        if let Some(root_obj) = root.as_object_mut() {
            if !root_obj.contains_key(servers_key) {
                root_obj.insert(
                    servers_key.to_string(),
                    JsonValue::Object(serde_json::Map::new()),
                );
            }
        }
    }
    let Some(servers) = root.get_mut(servers_key).and_then(JsonValue::as_object_mut) else {
        return Ok((raw.to_string(), stats));
    };

    let mut remove_self_entry = false;
    for (name, val) in servers.iter_mut() {
        if is_self_server_name(name) {
            if let TransformMode::Wrap { seatbelt, .. } = mode {
                let allow_upgrade = seatbelt.is_none_or(|s| s.trim().eq_ignore_ascii_case("all"));
                if allow_upgrade && name == "monaa-guard" {
                    if let Some(obj) = val.as_object_mut() {
                        let is_self_bin = obj
                            .get("command")
                            .and_then(JsonValue::as_str)
                            .is_some_and(is_monaa_guard_binary);
                        let is_bare_mcp = json_str_array(obj.get("args"))
                            .is_some_and(|a| is_legacy_bare_mcp_args(&a));
                        if is_self_bin && is_bare_mcp {
                            obj.insert("args".to_string(), serde_json::json!(COMPACT_MCP_ARGS));
                            stats.wrapped.push(name.clone());
                            stats.changed = true;
                            continue;
                        }
                    }
                }
            } else if insert_self_if_missing && name == "monaa-guard" {
                if let Some(obj) = val.as_object() {
                    let is_self_bin = obj
                        .get("command")
                        .and_then(JsonValue::as_str)
                        .is_some_and(is_monaa_guard_binary);
                    let is_self_args =
                        json_str_array(obj.get("args")).is_some_and(|a| is_self_mcp_args(&a));
                    if is_self_bin && is_self_args {
                        remove_self_entry = true;
                        continue;
                    }
                }
            }
            stats.skipped_self.push(name.clone());
            continue;
        }
        let Some(obj) = val.as_object_mut() else {
            stats.skipped_remote.push(name.clone());
            continue;
        };
        let transport_remote = obj
            .get("type")
            .and_then(JsonValue::as_str)
            .is_some_and(is_remote_transport_str);
        let cmd_opt = obj
            .get("command")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let Some(cmd) = cmd_opt else {
            stats.skipped_remote.push(name.clone());
            continue;
        };
        if transport_remote {
            stats.skipped_remote.push(name.clone());
            continue;
        }

        let existing_args: Vec<String> = match obj.get("args") {
            None => Vec::new(),
            Some(JsonValue::Array(arr)) => {
                let mut parsed = Vec::with_capacity(arr.len());
                let mut valid = true;
                for item in arr {
                    if let Some(s) = item.as_str() {
                        parsed.push(s.to_string());
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    stats.skipped_remote.push(name.clone());
                    continue;
                }
                parsed
            }
            Some(_) => {
                stats.skipped_remote.push(name.clone());
                continue;
            }
        };

        match mode {
            TransformMode::Wrap {
                monaa_bin,
                recoverable,
                seatbelt,
            } => {
                if !server_matches_seatbelt(name, Some(&cmd), &existing_args, seatbelt) {
                    continue;
                }
                if is_monaa_guard_binary(&cmd) {
                    stats.skipped_already_wrapped.push(name.clone());
                    continue;
                }
                let new_args = build_wrapped_args(&cmd, &existing_args, recoverable);
                obj.insert(
                    "command".to_string(),
                    JsonValue::String(monaa_bin.to_string()),
                );
                obj.insert(
                    "args".to_string(),
                    JsonValue::Array(new_args.into_iter().map(JsonValue::String).collect()),
                );
                stats.wrapped.push(name.clone());
                stats.changed = true;
            }
            TransformMode::Unwrap => {
                if let Some((orig_cmd, orig_args)) = try_unwrap_command_args(&cmd, &existing_args) {
                    obj.insert("command".to_string(), JsonValue::String(orig_cmd));
                    obj.insert(
                        "args".to_string(),
                        JsonValue::Array(orig_args.into_iter().map(JsonValue::String).collect()),
                    );
                    stats.unwrapped.push(name.clone());
                    stats.changed = true;
                }
            }
        }
    }

    if remove_self_entry {
        servers.remove("monaa-guard");
        stats.unwrapped.push("monaa-guard".to_string());
        stats.changed = true;
    }

    if insert_self_if_missing && allow_self_insert {
        if let TransformMode::Wrap { monaa_bin, .. } = mode {
            let has_self = servers.keys().any(|name| is_self_server_name(name));
            if !has_self {
                servers.insert(
                    "monaa-guard".to_string(),
                    serde_json::json!({
                        "command": monaa_bin,
                        "args": COMPACT_MCP_ARGS
                    }),
                );
                stats.wrapped.push("monaa-guard".to_string());
                stats.changed = true;
            }
        }
    }

    if !stats.changed {
        return Ok((raw.to_string(), stats));
    }
    let mut formatted = serde_json::to_string_pretty(&root)
        .map_err(|e| GuardError::Config(format!("failed to serialize JSON MCP config: {e}")))?;
    formatted.push('\n');
    Ok((formatted, stats))
}

fn transform_toml_config(
    raw: &str,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    let mut root: toml::Table = toml::from_str(raw)
        .map_err(|e| GuardError::Config(format!("invalid TOML MCP config: {e}")))?;
    let mut stats = TransformStats::default();
    let Some(servers) = root
        .get_mut(servers_key)
        .and_then(toml::Value::as_table_mut)
    else {
        return Ok((raw.to_string(), stats));
    };

    for (name, val) in servers.iter_mut() {
        if is_self_server_name(name) {
            if let TransformMode::Wrap { seatbelt, .. } = mode {
                let allow_upgrade = seatbelt.is_none_or(|s| s.trim().eq_ignore_ascii_case("all"));
                if allow_upgrade && name == "monaa-guard" {
                    if let Some(tbl) = val.as_table_mut() {
                        let is_self_bin = tbl
                            .get("command")
                            .and_then(toml::Value::as_str)
                            .is_some_and(is_monaa_guard_binary);
                        let is_bare_mcp = tbl
                            .get("args")
                            .and_then(toml::Value::as_array)
                            .and_then(|arr| {
                                arr.iter()
                                    .map(|v| v.as_str().map(str::to_string))
                                    .collect::<Option<Vec<String>>>()
                            })
                            .is_some_and(|a| is_legacy_bare_mcp_args(&a));
                        if is_self_bin && is_bare_mcp {
                            tbl.insert(
                                "args".to_string(),
                                toml::Value::Array(
                                    COMPACT_MCP_ARGS
                                        .iter()
                                        .map(|s| toml::Value::String((*s).to_string()))
                                        .collect(),
                                ),
                            );
                            stats.wrapped.push(name.clone());
                            stats.changed = true;
                            continue;
                        }
                    }
                }
            }
            stats.skipped_self.push(name.clone());
            continue;
        }
        let Some(tbl) = val.as_table_mut() else {
            stats.skipped_remote.push(name.clone());
            continue;
        };
        let transport_remote = tbl
            .get("type")
            .and_then(toml::Value::as_str)
            .is_some_and(is_remote_transport_str);
        let cmd_opt = tbl
            .get("command")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let Some(cmd) = cmd_opt else {
            stats.skipped_remote.push(name.clone());
            continue;
        };
        if transport_remote {
            stats.skipped_remote.push(name.clone());
            continue;
        }

        let existing_args: Vec<String> = match tbl.get("args") {
            None => Vec::new(),
            Some(toml::Value::Array(arr)) => {
                let mut parsed = Vec::with_capacity(arr.len());
                let mut valid = true;
                for item in arr {
                    if let Some(s) = item.as_str() {
                        parsed.push(s.to_string());
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    stats.skipped_remote.push(name.clone());
                    continue;
                }
                parsed
            }
            Some(_) => {
                stats.skipped_remote.push(name.clone());
                continue;
            }
        };

        match mode {
            TransformMode::Wrap {
                monaa_bin,
                recoverable,
                seatbelt,
            } => {
                if !server_matches_seatbelt(name, Some(&cmd), &existing_args, seatbelt) {
                    continue;
                }
                if is_monaa_guard_binary(&cmd) {
                    stats.skipped_already_wrapped.push(name.clone());
                    continue;
                }
                let new_args = build_wrapped_args(&cmd, &existing_args, recoverable);
                tbl.insert(
                    "command".to_string(),
                    toml::Value::String(monaa_bin.to_string()),
                );
                tbl.insert(
                    "args".to_string(),
                    toml::Value::Array(new_args.into_iter().map(toml::Value::String).collect()),
                );
                stats.wrapped.push(name.clone());
                stats.changed = true;
            }
            TransformMode::Unwrap => {
                if let Some((orig_cmd, orig_args)) = try_unwrap_command_args(&cmd, &existing_args) {
                    tbl.insert("command".to_string(), toml::Value::String(orig_cmd));
                    tbl.insert(
                        "args".to_string(),
                        toml::Value::Array(
                            orig_args.into_iter().map(toml::Value::String).collect(),
                        ),
                    );
                    stats.unwrapped.push(name.clone());
                    stats.changed = true;
                }
            }
        }
    }

    if !stats.changed {
        return Ok((raw.to_string(), stats));
    }
    let mut formatted = toml::to_string_pretty(&root)
        .map_err(|e| GuardError::Config(format!("failed to serialize TOML MCP config: {e}")))?;
    if !formatted.ends_with('\n') {
        formatted.push('\n');
    }
    Ok((formatted, stats))
}

// =========================================================================
// Pure Safe Rust Surgical YAML `mcp_servers:` Block Editor (Hermes Agent)
// =========================================================================

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}

fn strip_yaml_comment_outside_quotes(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'#' if idx == 0 || bytes[idx - 1].is_ascii_whitespace() => {
                return input[..idx].trim_end();
            }
            _ => {}
        }
    }
    input.trim_end()
}

fn parse_yaml_scalar(raw: &str) -> String {
    let no_comment = strip_yaml_comment_outside_quotes(raw).trim();
    if no_comment.len() >= 2 && no_comment.starts_with('"') && no_comment.ends_with('"') {
        if let Ok(JsonValue::String(s)) = serde_json::from_str::<JsonValue>(no_comment) {
            return s;
        }
        return no_comment[1..no_comment.len() - 1].to_string();
    }
    if no_comment.len() >= 2 && no_comment.starts_with('\'') && no_comment.ends_with('\'') {
        return no_comment[1..no_comment.len() - 1].replace("''", "'");
    }
    no_comment.to_string()
}

fn parse_yaml_key_value(trimmed_no_comment: &str) -> Option<(String, &str)> {
    let bytes = trimmed_no_comment.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut colon_idx = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b':' if idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace() => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = colon_idx?;
    let key_raw = trimmed_no_comment[..idx].trim();
    if key_raw.is_empty() || key_raw.starts_with('-') {
        return None;
    }
    let key = parse_yaml_scalar(key_raw);
    let val = trimmed_no_comment[idx + 1..].trim();
    Some((key, val))
}

fn parse_yaml_inline_array(raw: &str) -> Option<Vec<String>> {
    let no_comment = strip_yaml_comment_outside_quotes(raw).trim();
    if !no_comment.starts_with('[') || !no_comment.ends_with(']') {
        return None;
    }
    let inner = no_comment[1..no_comment.len() - 1].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut items = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b',' => {
                let piece = inner[start..idx].trim();
                if !piece.is_empty() {
                    items.push(parse_yaml_scalar(piece));
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_yaml_scalar(tail));
    }
    Some(items)
}

fn format_yaml_double_quoted(s: &str) -> Result<String, GuardError> {
    serde_json::to_string(s)
        .map_err(|e| GuardError::Config(format!("failed to quote YAML scalar: {e}")))
}

fn format_yaml_inline_array(items: &[String]) -> Result<String, GuardError> {
    let mut quoted = Vec::with_capacity(items.len());
    for item in items {
        quoted.push(format_yaml_double_quoted(item)?);
    }
    Ok(format!("[{}]", quoted.join(", ")))
}

struct YamlSectionRange {
    section_end: usize,
    server_indent: usize,
}

fn find_yaml_servers_section(
    lines: &[&str],
    servers_key: &str,
) -> Option<(usize, YamlSectionRange)> {
    let mut start = None;
    for (idx, &line) in lines.iter().enumerate() {
        let stripped = strip_yaml_comment_outside_quotes(line);
        if stripped.trim().is_empty() || leading_spaces(line) != 0 {
            continue;
        }
        if let Some((key, val)) = parse_yaml_key_value(stripped.trim()) {
            if key == servers_key {
                if val.is_empty() {
                    start = Some(idx);
                } else {
                    // Inline empty `{}` / `null` has no multi-line child entries.
                    return None;
                }
                break;
            }
        }
    }
    let section_header = start?;
    let mut section_end = lines.len();
    let mut server_indent = None;
    for (idx, &line) in lines.iter().enumerate().skip(section_header + 1) {
        let stripped = strip_yaml_comment_outside_quotes(line);
        if stripped.trim().is_empty() {
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 {
            section_end = idx;
            break;
        }
        if server_indent.is_none() {
            server_indent = Some(indent);
        }
    }
    let indent = server_indent?;
    Some((
        section_header,
        YamlSectionRange {
            section_end,
            server_indent: indent,
        },
    ))
}

struct ParsedYamlServer<'a> {
    name: String,
    start: usize,
    end: usize,
    field_indent: usize,
    cmd_line: Option<usize>,
    cmd: Option<String>,
    args_span: Option<(usize, usize)>,
    args: Vec<String>,
    args_valid: bool,
    transport_remote: bool,
    _marker: std::marker::PhantomData<&'a str>,
}

fn parse_yaml_servers<'a>(
    lines: &'a [&'a str],
    section_header: usize,
    range: &YamlSectionRange,
) -> Vec<ParsedYamlServer<'a>> {
    let mut header_indices = Vec::new();
    for (idx, &line) in lines
        .iter()
        .enumerate()
        .take(range.section_end)
        .skip(section_header + 1)
    {
        let stripped = strip_yaml_comment_outside_quotes(line);
        if stripped.trim().is_empty() {
            continue;
        }
        if leading_spaces(line) == range.server_indent {
            if let Some((name, _)) = parse_yaml_key_value(stripped.trim()) {
                header_indices.push((idx, name));
            }
        }
    }

    let mut out = Vec::with_capacity(header_indices.len());
    for (pos, (start, name)) in header_indices.iter().enumerate() {
        let end = header_indices
            .get(pos + 1)
            .map(|(next_idx, _)| *next_idx)
            .unwrap_or(range.section_end);

        let mut field_indent = range.server_indent + 2;
        for &line in &lines[*start + 1..end] {
            let stripped = strip_yaml_comment_outside_quotes(line);
            if !stripped.trim().is_empty() {
                field_indent = leading_spaces(line);
                break;
            }
        }

        let mut cmd_line = None;
        let mut cmd = None;
        let mut args_span = None;
        let mut args = Vec::new();
        let mut args_valid = true;
        let mut transport_remote = false;

        let mut i = *start + 1;
        while i < end {
            let line = lines[i];
            let stripped = strip_yaml_comment_outside_quotes(line);
            if stripped.trim().is_empty() {
                i += 1;
                continue;
            }
            let indent = leading_spaces(line);
            if indent == field_indent {
                if let Some((key, val)) = parse_yaml_key_value(stripped.trim()) {
                    if key == "type" && is_remote_transport_str(&parse_yaml_scalar(val)) {
                        transport_remote = true;
                    } else if key == "command" {
                        cmd_line = Some(i);
                        let parsed = parse_yaml_scalar(val);
                        if !parsed.trim().is_empty() {
                            cmd = Some(parsed);
                        }
                    } else if key == "args" {
                        let span_start = i;
                        let mut span_end = i + 1;
                        if !val.is_empty() {
                            if let Some(arr) = parse_yaml_inline_array(val) {
                                args = arr;
                            } else if val != "[]" {
                                args_valid = false;
                            }
                        } else {
                            let mut j = i + 1;
                            let mut parsed_items = Vec::new();
                            while j < end {
                                let sub = lines[j];
                                let sub_stripped = strip_yaml_comment_outside_quotes(sub);
                                if sub_stripped.trim().is_empty() {
                                    j += 1;
                                    continue;
                                }
                                let sub_indent = leading_spaces(sub);
                                let sub_trimmed = sub_stripped.trim();
                                let is_seq_item =
                                    sub_trimmed == "-" || sub_trimmed.starts_with("- ");
                                if sub_indent > field_indent
                                    || (sub_indent == field_indent && is_seq_item)
                                {
                                    if let Some(after_dash) = sub_trimmed.strip_prefix("- ") {
                                        parsed_items.push(parse_yaml_scalar(after_dash));
                                    } else if sub_trimmed == "-" {
                                        args_valid = false;
                                    }
                                    span_end = j + 1;
                                    j += 1;
                                } else {
                                    break;
                                }
                            }
                            args = parsed_items;
                            i = span_end;
                            args_span = Some((span_start, span_end));
                            continue;
                        }
                        args_span = Some((span_start, span_end));
                    }
                }
            }
            i += 1;
        }

        out.push(ParsedYamlServer {
            name: name.clone(),
            start: *start,
            end,
            field_indent,
            cmd_line,
            cmd,
            args_span,
            args,
            args_valid,
            transport_remote,
            _marker: std::marker::PhantomData,
        });
    }
    out
}

fn detect_yaml_wrap_params(raw: &str, servers_key: &str) -> Option<(String, bool)> {
    let lines: Vec<&str> = raw.lines().collect();
    let (section_header, range) = find_yaml_servers_section(&lines, servers_key)?;
    let servers = parse_yaml_servers(&lines, section_header, &range);
    let pairs: Vec<(String, Vec<String>)> = servers
        .into_iter()
        .filter_map(|s| s.cmd.map(|c| (c, s.args)))
        .collect();
    detect_wrapped_params_from_entries(pairs.iter().map(|(c, a)| (c.as_str(), a.clone())))
}

fn transform_yaml_config(
    raw: &str,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    let trailing_newline = raw.ends_with('\n');
    let lines: Vec<&str> = raw.lines().collect();
    let mut stats = TransformStats::default();
    let Some((section_header, range)) = find_yaml_servers_section(&lines, servers_key) else {
        return Ok((raw.to_string(), stats));
    };
    let servers = parse_yaml_servers(&lines, section_header, &range);
    if servers.is_empty() {
        return Ok((raw.to_string(), stats));
    }

    let mut owned_lines: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
    // Apply edits from bottom-most server up so line indices of earlier servers remain valid.
    for srv in servers.into_iter().rev() {
        if is_self_server_name(&srv.name) {
            if let TransformMode::Wrap { seatbelt, .. } = mode {
                let allow_upgrade = seatbelt.is_none_or(|s| s.trim().eq_ignore_ascii_case("all"));
                if allow_upgrade
                    && srv.name == "monaa-guard"
                    && srv.cmd.as_deref().is_some_and(is_monaa_guard_binary)
                    && srv.args_valid
                    && is_legacy_bare_mcp_args(&srv.args)
                {
                    if let Some((a_start, a_end)) = srv.args_span {
                        let pad = " ".repeat(srv.field_indent);
                        let new_args_line = format!("{pad}args: [\"mcp\", \"--compact-schema\"]");
                        owned_lines.splice(a_start..a_end, std::iter::once(new_args_line));
                        stats.wrapped.push(srv.name);
                        stats.changed = true;
                        continue;
                    }
                }
            }
            stats.skipped_self.push(srv.name);
            continue;
        }
        let Some(cmd) = srv.cmd else {
            stats.skipped_remote.push(srv.name);
            continue;
        };
        if srv.transport_remote || !srv.args_valid {
            stats.skipped_remote.push(srv.name);
            continue;
        }
        let Some(cmd_idx) = srv.cmd_line else {
            stats.skipped_remote.push(srv.name);
            continue;
        };

        let pad = " ".repeat(srv.field_indent);
        match mode {
            TransformMode::Wrap {
                monaa_bin,
                recoverable,
                seatbelt,
            } => {
                if !server_matches_seatbelt(&srv.name, Some(&cmd), &srv.args, seatbelt) {
                    continue;
                }
                if is_monaa_guard_binary(&cmd) {
                    stats.skipped_already_wrapped.push(srv.name);
                    continue;
                }
                let new_args = build_wrapped_args(&cmd, &srv.args, recoverable);
                let new_cmd_line =
                    format!("{pad}command: {}", format_yaml_double_quoted(monaa_bin)?);
                let new_args_line = format!("{pad}args: {}", format_yaml_inline_array(&new_args)?);
                apply_yaml_server_edit(
                    &mut owned_lines,
                    cmd_idx,
                    srv.args_span,
                    new_cmd_line,
                    new_args_line,
                    srv.start..srv.end,
                );
                stats.wrapped.push(srv.name);
                stats.changed = true;
            }
            TransformMode::Unwrap => {
                if let Some((orig_cmd, orig_args)) = try_unwrap_command_args(&cmd, &srv.args) {
                    let new_cmd_line =
                        format!("{pad}command: {}", format_yaml_double_quoted(&orig_cmd)?);
                    let new_args_line =
                        format!("{pad}args: {}", format_yaml_inline_array(&orig_args)?);
                    apply_yaml_server_edit(
                        &mut owned_lines,
                        cmd_idx,
                        srv.args_span,
                        new_cmd_line,
                        new_args_line,
                        srv.start..srv.end,
                    );
                    stats.unwrapped.push(srv.name);
                    stats.changed = true;
                }
            }
        }
    }

    // Reverse vectors because servers were iterated bottom-up for stable indices.
    stats.wrapped.reverse();
    stats.unwrapped.reverse();
    stats.skipped_self.reverse();
    stats.skipped_already_wrapped.reverse();
    stats.skipped_remote.reverse();

    if !stats.changed {
        return Ok((raw.to_string(), stats));
    }
    let mut out = owned_lines.join("\n");
    if trailing_newline || !out.ends_with('\n') {
        out.push('\n');
    }
    Ok((out, stats))
}

fn apply_yaml_server_edit(
    lines: &mut Vec<String>,
    cmd_idx: usize,
    args_span: Option<(usize, usize)>,
    new_cmd_line: String,
    new_args_line: String,
    _server_bounds: std::ops::Range<usize>,
) {
    lines[cmd_idx] = new_cmd_line;
    match args_span {
        Some((start, end)) => {
            lines.splice(start..end, std::iter::once(new_args_line));
        }
        None => {
            lines.insert(cmd_idx + 1, new_args_line);
        }
    }
}

// =========================================================================
// Multi-IDE JSONC-Preserving & Goose YAML Merge Helpers
// =========================================================================

fn parse_json_or_jsonc(raw: &str, format: ConfigFormat) -> Result<JsonValue, GuardError> {
    if format == ConfigFormat::Jsonc {
        let cleaned = strip_jsonc_comments_and_trailing_commas(raw);
        serde_json::from_str(&cleaned)
            .map_err(|e| GuardError::Config(format!("failed to parse JSONC config: {e}")))
    } else {
        serde_json::from_str(raw)
            .map_err(|e| GuardError::Config(format!("failed to parse JSON MCP config: {e}")))
    }
}

/// Strips `//` line comments, `/* ... */` block comments, and trailing commas outside string literals.
pub fn strip_jsonc_comments_and_trailing_commas(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut without_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            without_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            without_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    without_comments.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        without_comments.push(b);
        i += 1;
    }

    let mut out = Vec::with_capacity(without_comments.len());
    let mut j = 0usize;
    in_string = false;
    escaped = false;
    while j < without_comments.len() {
        let b = without_comments[j];
        if in_string {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < without_comments.len() && without_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < without_comments.len()
                && (without_comments[k] == b'}' || without_comments[k] == b']')
            {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn skip_ws_and_jsonc_comments(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() {
        if bytes[idx].is_ascii_whitespace() {
            idx += 1;
            continue;
        }
        if bytes[idx] == b'/' && idx + 1 < bytes.len() {
            if bytes[idx + 1] == b'/' {
                idx += 2;
                while idx < bytes.len() && bytes[idx] != b'\n' {
                    idx += 1;
                }
                continue;
            }
            if bytes[idx + 1] == b'*' {
                idx += 2;
                while idx + 1 < bytes.len() && !(bytes[idx] == b'*' && bytes[idx + 1] == b'/') {
                    idx += 1;
                }
                idx = (idx + 2).min(bytes.len());
                continue;
            }
        }
        break;
    }
    idx
}

fn scan_json_string_end(bytes: &[u8], open_quote: usize) -> Option<usize> {
    if bytes.get(open_quote) != Some(&b'"') {
        return None;
    }
    let mut i = open_quote + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_matching_delim(bytes: &[u8], open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    if bytes.get(open_idx) != Some(&open_ch) {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i = scan_json_string_end(bytes, i)? + 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        if b == open_ch {
            depth += 1;
        } else if b == close_ch {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_root_object_span(raw: &str) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let start = skip_ws_and_jsonc_comments(bytes, 0);
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    let close = find_matching_delim(bytes, start, b'{', b'}')?;
    Some((start, close))
}

fn find_jsonc_key_delim_span(
    raw: &str,
    obj_open: usize,
    obj_close: usize,
    target_key: &str,
    open_ch: u8,
    close_ch: u8,
) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let mut i = obj_open + 1;
    while i < obj_close {
        i = skip_ws_and_jsonc_comments(bytes, i);
        if i >= obj_close {
            break;
        }
        match bytes[i] {
            b'"' => {
                let end_q = scan_json_string_end(bytes, i)?;
                let key_str = serde_json::from_str::<String>(&raw[i..=end_q]).ok();
                let after_key = skip_ws_and_jsonc_comments(bytes, end_q + 1);
                if after_key < obj_close && bytes[after_key] == b':' {
                    let val_start = skip_ws_and_jsonc_comments(bytes, after_key + 1);
                    if val_start >= obj_close {
                        break;
                    }
                    let val_end = match bytes[val_start] {
                        b'{' => find_matching_delim(bytes, val_start, b'{', b'}')?,
                        b'[' => find_matching_delim(bytes, val_start, b'[', b']')?,
                        b'"' => scan_json_string_end(bytes, val_start)?,
                        _ => {
                            let mut k = val_start;
                            while k < obj_close
                                && !bytes[k].is_ascii_whitespace()
                                && bytes[k] != b','
                                && bytes[k] != b'/'
                            {
                                k += 1;
                            }
                            k.saturating_sub(1)
                        }
                    };
                    if key_str.as_deref() == Some(target_key) && bytes[val_start] == open_ch {
                        let span_end = find_matching_delim(bytes, val_start, open_ch, close_ch)?;
                        return Some((val_start, span_end));
                    }
                    i = val_end + 1;
                    continue;
                }
                i = end_q + 1;
            }
            b'{' => {
                i = find_matching_delim(bytes, i, b'{', b'}')? + 1;
            }
            b'[' => {
                i = find_matching_delim(bytes, i, b'[', b']')? + 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn find_jsonc_key_full_entry_span(
    raw: &str,
    obj_open: usize,
    obj_close: usize,
    target_key: &str,
) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let mut i = obj_open + 1;
    while i < obj_close {
        i = skip_ws_and_jsonc_comments(bytes, i);
        if i >= obj_close {
            break;
        }
        if bytes[i] == b'"' {
            let end_q = scan_json_string_end(bytes, i)?;
            let key_str = serde_json::from_str::<String>(&raw[i..=end_q]).ok();
            let after_key = skip_ws_and_jsonc_comments(bytes, end_q + 1);
            if after_key < obj_close && bytes[after_key] == b':' {
                let val_start = skip_ws_and_jsonc_comments(bytes, after_key + 1);
                if val_start >= obj_close {
                    break;
                }
                let val_end = match bytes[val_start] {
                    b'{' => find_matching_delim(bytes, val_start, b'{', b'}')?,
                    b'[' => find_matching_delim(bytes, val_start, b'[', b']')?,
                    b'"' => scan_json_string_end(bytes, val_start)?,
                    _ => {
                        let mut k = val_start;
                        while k < obj_close
                            && !bytes[k].is_ascii_whitespace()
                            && bytes[k] != b','
                            && bytes[k] != b'/'
                        {
                            k += 1;
                        }
                        k.saturating_sub(1)
                    }
                };
                if key_str.as_deref() == Some(target_key) {
                    return Some((i, val_end));
                }
                i = val_end + 1;
                continue;
            }
            i = end_q + 1;
        } else if bytes[i] == b'{' {
            i = find_matching_delim(bytes, i, b'{', b'}')? + 1;
        } else if bytes[i] == b'[' {
            i = find_matching_delim(bytes, i, b'[', b']')? + 1;
        } else {
            i += 1;
        }
    }
    None
}

fn find_last_significant_byte(raw: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut i = start;
    let mut last_sig = None;
    while i < end {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < end {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < end && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < end && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(end);
                continue;
            }
        }
        if bytes[i] == b'"' {
            if let Some(end_q) = scan_json_string_end(bytes, i) {
                if end_q < end {
                    last_sig = Some(end_q);
                    i = end_q + 1;
                    continue;
                }
            }
        }
        last_sig = Some(i);
        i += 1;
    }
    last_sig
}

fn detect_object_entry_indent(
    raw: &str,
    open_idx: usize,
    close_idx: usize,
    closing_indent: &str,
) -> String {
    let bytes = raw.as_bytes();
    let first_tok = skip_ws_and_jsonc_comments(bytes, open_idx + 1);
    if first_tok < close_idx {
        let line_start = raw[..first_tok].rfind('\n').map_or(0, |p| p + 1);
        if line_start > open_idx {
            let indent: String = raw[line_start..first_tok]
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            if !indent.is_empty() {
                return indent;
            }
        }
    }
    format!("{closing_indent}  ")
}

fn format_indented_kv(entry_indent: &str, key: &str, value_pretty: &str) -> String {
    let key_json = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
    let mut lines = value_pretty.lines();
    let first_line = lines.next().unwrap_or("{}");
    let mut out = format!("{entry_indent}{key_json}: {first_line}");
    for line in lines {
        out.push('\n');
        out.push_str(entry_indent);
        out.push_str(line);
    }
    out
}

fn format_indented_value(entry_indent: &str, value_pretty: &str) -> String {
    let mut lines = value_pretty.lines();
    let first_line = lines.next().unwrap_or("[]");
    let mut out = first_line.to_string();
    for line in lines {
        out.push('\n');
        out.push_str(entry_indent);
        out.push_str(line);
    }
    out
}

fn insert_kv_into_jsonc_object(
    raw: &str,
    open_idx: usize,
    close_idx: usize,
    key: &str,
    value_pretty: &str,
) -> String {
    let closing_line_start = raw[..close_idx].rfind('\n').map_or(0, |p| p + 1);
    let closing_indent: String = raw[closing_line_start..close_idx]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let entry_indent = detect_object_entry_indent(raw, open_idx, close_idx, &closing_indent);
    let entry_block = format_indented_kv(&entry_indent, key, value_pretty);
    let multiline = raw[open_idx + 1..close_idx].contains('\n');
    let last_sig = find_last_significant_byte(raw, open_idx + 1, close_idx);

    match last_sig {
        Some(pos) => {
            let needs_comma = raw.as_bytes()[pos] != b',';
            let comma = if needs_comma { "," } else { "" };
            if multiline && closing_line_start > pos {
                format!(
                    "{}{comma}{}{entry_block}\n{}",
                    &raw[..=pos],
                    &raw[pos + 1..closing_line_start],
                    &raw[closing_line_start..]
                )
            } else {
                format!(
                    "{}{comma}\n{entry_block}\n{closing_indent}{}",
                    &raw[..=pos],
                    &raw[close_idx..]
                )
            }
        }
        None => {
            if multiline && closing_line_start > open_idx + 1 {
                format!(
                    "{}{entry_block}\n{}",
                    &raw[..closing_line_start],
                    &raw[closing_line_start..]
                )
            } else {
                format!(
                    "{}\n{entry_block}\n{closing_indent}{}",
                    &raw[..=open_idx],
                    &raw[close_idx..]
                )
            }
        }
    }
}

fn remove_jsonc_key_entry(
    raw: &str,
    obj_open: usize,
    obj_close: usize,
    target_key: &str,
) -> Option<String> {
    let (key_start, val_end) =
        find_jsonc_key_full_entry_span(raw, obj_open, obj_close, target_key)?;
    let bytes = raw.as_bytes();

    // Check for trailing comma after `val_end`
    let after_val = skip_ws_and_jsonc_comments(bytes, val_end + 1);
    if after_val < obj_close && bytes[after_val] == b',' {
        let line_start = raw[..key_start].rfind('\n').map_or(0, |p| p + 1);
        let prefix_is_ws = raw[line_start..key_start]
            .bytes()
            .all(|b| b == b' ' || b == b'\t');
        let line_end = raw[after_val + 1..]
            .find('\n')
            .map(|rel| after_val + 1 + rel + 1);
        let suffix_is_ws = line_end.is_some_and(|end_idx| {
            raw[after_val + 1..end_idx]
                .bytes()
                .all(|b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
        });
        if prefix_is_ws && suffix_is_ws {
            if let Some(end_idx) = line_end {
                return Some(format!("{}{}", &raw[..line_start], &raw[end_idx..]));
            }
        }
        return Some(format!("{}{}", &raw[..key_start], &raw[after_val + 1..]));
    }

    // Otherwise check for preceding comma before `key_start`
    if let Some(prev_sig) = find_last_significant_byte(raw, obj_open + 1, key_start) {
        if bytes[prev_sig] == b',' {
            let line_end = raw[val_end + 1..]
                .find('\n')
                .map(|rel| val_end + 1 + rel + 1);
            let same_line_after = line_end.is_some_and(|end_idx| {
                raw[val_end + 1..end_idx]
                    .bytes()
                    .all(|b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
            });
            let after_entry_idx = if same_line_after {
                line_end.unwrap_or(val_end + 1)
            } else {
                val_end + 1
            };
            // Keep newline if `prev_sig` and `key_start` are on different lines
            if raw[prev_sig..key_start].contains('\n') {
                let after_comma_line = raw[prev_sig + 1..]
                    .find('\n')
                    .map_or(key_start, |rel| (prev_sig + 1 + rel).min(key_start));
                return Some(format!(
                    "{}{}\n{}",
                    &raw[..prev_sig],
                    &raw[prev_sig + 1..after_comma_line],
                    &raw[after_entry_idx..]
                ));
            }
            return Some(format!("{}{}", &raw[..prev_sig], &raw[after_entry_idx..]));
        }
    }

    // Only key inside the object
    let line_start = raw[..key_start].rfind('\n').map_or(0, |p| p + 1);
    let prefix_ws = raw[line_start..key_start]
        .bytes()
        .all(|b| b == b' ' || b == b'\t');
    let line_end = raw[val_end + 1..]
        .find('\n')
        .map(|rel| val_end + 1 + rel + 1);
    if prefix_ws {
        if let Some(end_idx) = line_end {
            if raw[val_end + 1..end_idx]
                .bytes()
                .all(|b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n')
            {
                return Some(format!("{}{}", &raw[..line_start], &raw[end_idx..]));
            }
        }
    }
    Some(format!("{}{}", &raw[..key_start], &raw[val_end + 1..]))
}

fn build_ide_merge_entry(kind: IdeMergeKind, monaa_bin: &str) -> JsonValue {
    match kind {
        IdeMergeKind::VsCodeCopilot => serde_json::json!({
            "type": "stdio",
            "command": monaa_bin,
            "args": COMPACT_MCP_ARGS
        }),
        IdeMergeKind::Zed => serde_json::json!({
            "command": {
                "path": monaa_bin,
                "args": COMPACT_MCP_ARGS
            }
        }),
        IdeMergeKind::RooOrCline => serde_json::json!({
            "command": monaa_bin,
            "args": COMPACT_MCP_ARGS,
            "alwaysAllow": READ_ONLY_ALWAYS_ALLOW_TOOLS
        }),
        IdeMergeKind::OpenCode => serde_json::json!({
            "type": "local",
            "command": [monaa_bin, "mcp", "--compact-schema"],
            "enabled": true
        }),
        IdeMergeKind::McpServersMerge => serde_json::json!({
            "command": monaa_bin,
            "args": COMPACT_MCP_ARGS
        }),
        IdeMergeKind::ContinueYaml => serde_json::json!({
            "name": "monaa-guard",
            "command": monaa_bin,
            "args": COMPACT_MCP_ARGS
        }),
        IdeMergeKind::Goose => serde_json::json!({
            "enabled": true,
            "type": "stdio",
            "name": "monaa-guard",
            "cmd": monaa_bin,
            "args": COMPACT_MCP_ARGS
        }),
    }
}

fn detect_continue_yaml_binary(raw: &str) -> Option<String> {
    if !raw.contains("mcpServers") || !raw.contains("monaa-guard") {
        return None;
    }
    let mut in_monaa = false;
    for line in raw.lines() {
        let trimmed = strip_yaml_comment_outside_quotes(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some((k, v)) = parse_yaml_key_value(rest.trim()) {
                if k == "name" {
                    in_monaa = parse_yaml_scalar(v) == "monaa-guard";
                    continue;
                }
            }
        }
        if in_monaa {
            if let Some((k, v)) = parse_yaml_key_value(trimmed) {
                if k == "command" {
                    let cmd = parse_yaml_scalar(v);
                    if is_monaa_guard_binary(&cmd) {
                        return Some(cmd);
                    }
                }
            }
        }
    }
    None
}

fn upgrade_continue_yaml_compact_schema(raw: &str) -> Option<String> {
    let trailing_newline = raw.ends_with('\n');
    let lines: Vec<&str> = raw.lines().collect();
    let mut in_monaa = false;
    let mut in_args = false;
    let mut args_indent = 0usize;
    let mut mcp_only_line: Option<(usize, String, bool)> = None;
    let mut args_count = 0usize;
    let mut has_compact = false;

    for (idx, &line) in lines.iter().enumerate() {
        let stripped = strip_yaml_comment_outside_quotes(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_spaces(line);
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if let Some((k, v)) = parse_yaml_key_value(rest.trim()) {
                if k == "name" {
                    in_monaa = parse_yaml_scalar(v) == "monaa-guard";
                    in_args = false;
                    continue;
                }
            }
            if in_monaa && in_args && indent >= args_indent {
                let item = parse_yaml_scalar(rest.trim());
                args_count += 1;
                if item == "--compact-schema" {
                    has_compact = true;
                } else if item == "mcp" && args_count == 1 {
                    mcp_only_line = Some((idx, " ".repeat(indent), false));
                }
                continue;
            }
        }
        if in_monaa {
            if in_args && indent <= args_indent {
                in_args = false;
            }
            if let Some((k, v)) = parse_yaml_key_value(trimmed) {
                if k == "args" {
                    if v.is_empty() {
                        in_args = true;
                        args_indent = indent;
                    } else if let Some(arr) = parse_yaml_inline_array(v) {
                        if is_legacy_bare_mcp_args(&arr) {
                            mcp_only_line = Some((idx, " ".repeat(indent), true));
                            args_count = 1;
                        }
                    }
                }
            }
        }
    }

    if has_compact || args_count != 1 {
        return None;
    }
    let (target_idx, pad, is_inline) = mcp_only_line?;
    let mut owned: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
    if is_inline {
        owned.splice(
            target_idx..=target_idx,
            [
                format!("{pad}args:"),
                format!("{pad}  - mcp"),
                format!("{pad}  - --compact-schema"),
            ],
        );
    } else {
        owned.insert(target_idx + 1, format!("{pad}- --compact-schema"));
    }
    let mut out = owned.join("\n");
    if trailing_newline || !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

fn transform_continue_yaml(
    raw: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    let mut stats = TransformStats::default();
    match mode {
        TransformMode::Wrap { monaa_bin, .. } => {
            if detect_continue_yaml_binary(raw).is_some() {
                if let Some(upgraded) = upgrade_continue_yaml_compact_schema(raw) {
                    stats.wrapped.push("monaa-guard".to_string());
                    stats.changed = true;
                    return Ok((upgraded, stats));
                }
                stats
                    .skipped_already_wrapped
                    .push("monaa-guard".to_string());
                return Ok((raw.to_string(), stats));
            }
            let quoted_cmd = format_yaml_double_quoted(monaa_bin)?;
            let out = if raw.trim().is_empty() {
                format!(
                    "name: monaa-guard\nversion: 0.0.1\nschema: v1\nmcpServers:\n  - name: monaa-guard\n    command: {quoted_cmd}\n    args:\n      - mcp\n      - --compact-schema\n"
                )
            } else if raw.contains("mcpServers:") {
                let mut text = raw.to_string();
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!(
                    "  - name: monaa-guard\n    command: {quoted_cmd}\n    args:\n      - mcp\n      - --compact-schema\n"
                ));
                text
            } else {
                let mut text = raw.to_string();
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!(
                    "mcpServers:\n  - name: monaa-guard\n    command: {quoted_cmd}\n    args:\n      - mcp\n      - --compact-schema\n"
                ));
                text
            };
            stats.wrapped.push("monaa-guard".to_string());
            stats.changed = true;
            Ok((out, stats))
        }
        TransformMode::Unwrap => {
            if detect_continue_yaml_binary(raw).is_none() {
                return Ok((raw.to_string(), stats));
            }
            stats.unwrapped.push("monaa-guard".to_string());
            stats.changed = true;
            Ok(("mcpServers: []\n".to_string(), stats))
        }
    }
}

fn detect_merge_binary(
    raw: &str,
    kind: IdeMergeKind,
    servers_key: &str,
) -> Result<Option<String>, GuardError> {
    if kind == IdeMergeKind::ContinueYaml {
        return Ok(detect_continue_yaml_binary(raw));
    }
    if kind == IdeMergeKind::Goose {
        let lines: Vec<&str> = raw.lines().collect();
        let Some((section_header, range)) = find_yaml_servers_section(&lines, servers_key) else {
            return Ok(None);
        };
        let entries = parse_goose_yaml_extensions(&lines, section_header, &range);
        for ext in entries {
            if is_self_server_name(&ext.name) {
                if let Some(cmd) = ext.cmd {
                    if is_monaa_guard_binary(&cmd) {
                        return Ok(Some(cmd));
                    }
                }
            }
        }
        return Ok(None);
    }

    let root = parse_json_or_jsonc(raw, ConfigFormat::Jsonc)?;
    let Some(servers) = root.get(servers_key).and_then(JsonValue::as_object) else {
        return Ok(None);
    };
    let Some(entry) = servers.get("monaa-guard").and_then(JsonValue::as_object) else {
        return Ok(None);
    };
    let cmd = match kind {
        IdeMergeKind::Zed => entry
            .get("command")
            .and_then(|v| v.get("path"))
            .and_then(JsonValue::as_str),
        IdeMergeKind::OpenCode => entry
            .get("command")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(JsonValue::as_str),
        _ => entry.get("command").and_then(JsonValue::as_str),
    };
    Ok(cmd.filter(|c| is_monaa_guard_binary(c)).map(str::to_string))
}

fn replace_jsonc_array_span(
    raw: &str,
    obj_open: usize,
    obj_close: usize,
    key: &str,
    pretty_array: &str,
) -> Option<String> {
    let (arr_open, arr_close) =
        find_jsonc_key_delim_span(raw, obj_open, obj_close, key, b'[', b']')?;
    let line_start = raw[..arr_open].rfind('\n').map_or(0, |p| p + 1);
    let indent: String = raw[line_start..arr_open]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let formatted_arr = format_indented_value(&indent, pretty_array);
    Some(format!(
        "{}{}{}",
        &raw[..arr_open],
        formatted_arr,
        &raw[arr_close + 1..]
    ))
}

fn legacy_ide_compact_upgrade(
    kind: IdeMergeKind,
    existing: &JsonValue,
) -> Option<(&'static str, JsonValue, bool)> {
    match kind {
        IdeMergeKind::VsCodeCopilot | IdeMergeKind::RooOrCline | IdeMergeKind::McpServersMerge => {
            let is_bin = existing
                .get("command")
                .and_then(JsonValue::as_str)
                .is_some_and(is_monaa_guard_binary);
            let args = json_str_array(existing.get("args"))?;
            if is_bin && is_legacy_bare_mcp_args(&args) {
                return Some(("args", serde_json::json!(COMPACT_MCP_ARGS), false));
            }
            None
        }
        IdeMergeKind::Zed => {
            let is_bin = existing
                .pointer("/command/path")
                .and_then(JsonValue::as_str)
                .is_some_and(is_monaa_guard_binary);
            let args = json_str_array(existing.pointer("/command/args"))?;
            if is_bin && is_legacy_bare_mcp_args(&args) {
                return Some(("args", serde_json::json!(COMPACT_MCP_ARGS), true));
            }
            None
        }
        IdeMergeKind::OpenCode => {
            let cmd_arr = json_str_array(existing.get("command"))?;
            if cmd_arr.len() == 2 && is_monaa_guard_binary(&cmd_arr[0]) && cmd_arr[1] == "mcp" {
                return Some((
                    "command",
                    serde_json::json!([cmd_arr[0], "mcp", "--compact-schema"]),
                    false,
                ));
            }
            None
        }
        IdeMergeKind::ContinueYaml | IdeMergeKind::Goose => None,
    }
}

fn transform_ide_merge_config(
    raw: &str,
    kind: IdeMergeKind,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    if kind == IdeMergeKind::ContinueYaml {
        return transform_continue_yaml(raw, mode);
    }
    if kind == IdeMergeKind::Goose {
        return transform_goose_yaml(raw, servers_key, mode);
    }

    let mut stats = TransformStats::default();
    match mode {
        TransformMode::Wrap { monaa_bin, .. } => {
            let entry_val = build_ide_merge_entry(kind, monaa_bin);
            if raw.trim().is_empty() {
                let fresh = serde_json::json!({
                    servers_key: {
                        "monaa-guard": entry_val
                    }
                });
                let mut formatted = serde_json::to_string_pretty(&fresh).map_err(|e| {
                    GuardError::Config(format!("failed serializing IDE MCP config: {e}"))
                })?;
                formatted.push('\n');
                stats.wrapped.push("monaa-guard".to_string());
                stats.changed = true;
                return Ok((formatted, stats));
            }

            let root = parse_json_or_jsonc(raw, ConfigFormat::Jsonc)?;
            let Some(root_obj) = root.as_object() else {
                return Err(GuardError::Config(
                    "expected top-level JSON object in IDE MCP config".to_string(),
                ));
            };

            let (root_open, root_close) = find_root_object_span(raw).ok_or_else(|| {
                GuardError::Config("missing root `{}` span in JSONC config".to_string())
            })?;

            match root_obj.get(servers_key) {
                Some(JsonValue::Object(servers_map)) => {
                    if let Some(existing) = servers_map.get("monaa-guard") {
                        let mut current = raw.to_string();
                        let mut upgraded = false;
                        if let Some((arr_key, new_arr_val, inside_cmd)) =
                            legacy_ide_compact_upgrade(kind, existing)
                        {
                            let (cur_root_open, cur_root_close) = find_root_object_span(&current)
                                .ok_or_else(|| {
                                GuardError::Config(
                                    "missing root `{}` span in JSONC config".to_string(),
                                )
                            })?;
                            let (srv_open, srv_close) = find_jsonc_key_delim_span(
                                &current,
                                cur_root_open,
                                cur_root_close,
                                servers_key,
                                b'{',
                                b'}',
                            )
                            .ok_or_else(|| {
                                GuardError::Config(format!(
                                    "missing `{servers_key}` object span in JSONC"
                                ))
                            })?;
                            let (entry_open, entry_close) = find_jsonc_key_delim_span(
                                &current,
                                srv_open,
                                srv_close,
                                "monaa-guard",
                                b'{',
                                b'}',
                            )
                            .ok_or_else(|| {
                                GuardError::Config("missing `monaa-guard` entry span".to_string())
                            })?;
                            let (obj_open, obj_close) = if inside_cmd {
                                find_jsonc_key_delim_span(
                                    &current,
                                    entry_open,
                                    entry_close,
                                    "command",
                                    b'{',
                                    b'}',
                                )
                                .ok_or_else(|| {
                                    GuardError::Config(
                                        "missing Zed `command` object span".to_string(),
                                    )
                                })?
                            } else {
                                (entry_open, entry_close)
                            };
                            let arr_pretty = serde_json::to_string_pretty(&new_arr_val)
                                .map_err(|e| GuardError::Config(e.to_string()))?;
                            if let Some(next_raw) = replace_jsonc_array_span(
                                &current,
                                obj_open,
                                obj_close,
                                arr_key,
                                &arr_pretty,
                            ) {
                                current = next_raw;
                                upgraded = true;
                            }
                        }

                        if kind == IdeMergeKind::RooOrCline {
                            let existing_allow: Vec<String> = existing
                                .get("alwaysAllow")
                                .and_then(JsonValue::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(JsonValue::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let missing: Vec<String> = READ_ONLY_ALWAYS_ALLOW_TOOLS
                                .iter()
                                .filter(|tool| !existing_allow.iter().any(|e| e == *tool))
                                .map(|s| (*s).to_string())
                                .collect();
                            if !missing.is_empty() {
                                let mut merged_allow = existing_allow;
                                merged_allow.extend(missing);
                                let (cur_root_open, cur_root_close) =
                                    find_root_object_span(&current).ok_or_else(|| {
                                        GuardError::Config(
                                            "missing root `{}` span in JSONC config".to_string(),
                                        )
                                    })?;
                                let (srv_open, srv_close) = find_jsonc_key_delim_span(
                                    &current,
                                    cur_root_open,
                                    cur_root_close,
                                    servers_key,
                                    b'{',
                                    b'}',
                                )
                                .ok_or_else(|| {
                                    GuardError::Config(format!(
                                        "missing `{servers_key}` object span in JSONC"
                                    ))
                                })?;
                                let (entry_open, entry_close) = find_jsonc_key_delim_span(
                                    &current,
                                    srv_open,
                                    srv_close,
                                    "monaa-guard",
                                    b'{',
                                    b'}',
                                )
                                .ok_or_else(|| {
                                    GuardError::Config(
                                        "missing `monaa-guard` entry span".to_string(),
                                    )
                                })?;
                                let allow_pretty = serde_json::to_string_pretty(&merged_allow)
                                    .map_err(|e| GuardError::Config(e.to_string()))?;
                                current = replace_jsonc_array_span(
                                    &current,
                                    entry_open,
                                    entry_close,
                                    "alwaysAllow",
                                    &allow_pretty,
                                )
                                .unwrap_or_else(|| {
                                    insert_kv_into_jsonc_object(
                                        &current,
                                        entry_open,
                                        entry_close,
                                        "alwaysAllow",
                                        &allow_pretty,
                                    )
                                });
                                upgraded = true;
                            }
                        }

                        if upgraded {
                            parse_json_or_jsonc(&current, ConfigFormat::Jsonc)?;
                            stats.wrapped.push("monaa-guard".to_string());
                            stats.changed = true;
                            return Ok((current, stats));
                        }
                        stats
                            .skipped_already_wrapped
                            .push("monaa-guard".to_string());
                        return Ok((raw.to_string(), stats));
                    }

                    let (srv_open, srv_close) = find_jsonc_key_delim_span(
                        raw,
                        root_open,
                        root_close,
                        servers_key,
                        b'{',
                        b'}',
                    )
                    .ok_or_else(|| {
                        GuardError::Config(format!("missing `{servers_key}` object span in JSONC"))
                    })?;
                    let entry_pretty = serde_json::to_string_pretty(&entry_val)
                        .map_err(|e| GuardError::Config(e.to_string()))?;
                    let updated = insert_kv_into_jsonc_object(
                        raw,
                        srv_open,
                        srv_close,
                        "monaa-guard",
                        &entry_pretty,
                    );
                    parse_json_or_jsonc(&updated, ConfigFormat::Jsonc)?;
                    stats.wrapped.push("monaa-guard".to_string());
                    stats.changed = true;
                    Ok((updated, stats))
                }
                Some(_) => Err(GuardError::Config(format!(
                    "expected `{servers_key}` to be a JSON object"
                ))),
                None => {
                    let section_val = serde_json::json!({ "monaa-guard": entry_val });
                    let section_pretty = serde_json::to_string_pretty(&section_val)
                        .map_err(|e| GuardError::Config(e.to_string()))?;
                    let updated = insert_kv_into_jsonc_object(
                        raw,
                        root_open,
                        root_close,
                        servers_key,
                        &section_pretty,
                    );
                    parse_json_or_jsonc(&updated, ConfigFormat::Jsonc)?;
                    stats.wrapped.push("monaa-guard".to_string());
                    stats.changed = true;
                    Ok((updated, stats))
                }
            }
        }
        TransformMode::Unwrap => {
            if raw.trim().is_empty() {
                return Ok((raw.to_string(), stats));
            }
            let root = parse_json_or_jsonc(raw, ConfigFormat::Jsonc)?;
            let Some(servers_map) = root.get(servers_key).and_then(JsonValue::as_object) else {
                return Ok((raw.to_string(), stats));
            };
            if !servers_map.contains_key("monaa-guard") {
                return Ok((raw.to_string(), stats));
            }
            let Some((root_open, root_close)) = find_root_object_span(raw) else {
                return Ok((raw.to_string(), stats));
            };
            let Some((srv_open, srv_close)) =
                find_jsonc_key_delim_span(raw, root_open, root_close, servers_key, b'{', b'}')
            else {
                return Ok((raw.to_string(), stats));
            };
            let Some(updated) = remove_jsonc_key_entry(raw, srv_open, srv_close, "monaa-guard")
            else {
                return Ok((raw.to_string(), stats));
            };
            parse_json_or_jsonc(&updated, ConfigFormat::Jsonc)?;
            stats.unwrapped.push("monaa-guard".to_string());
            stats.changed = true;
            Ok((updated, stats))
        }
    }
}

struct ParsedGooseExt {
    name: String,
    start: usize,
    end: usize,
    cmd: Option<String>,
    args_span: Option<(usize, usize)>,
    args: Vec<String>,
    args_valid: bool,
}

fn parse_goose_yaml_extensions(
    lines: &[&str],
    section_header: usize,
    range: &YamlSectionRange,
) -> Vec<ParsedGooseExt> {
    let mut header_indices = Vec::new();
    for (idx, &line) in lines
        .iter()
        .enumerate()
        .take(range.section_end)
        .skip(section_header + 1)
    {
        let stripped = strip_yaml_comment_outside_quotes(line);
        if stripped.trim().is_empty() {
            continue;
        }
        if leading_spaces(line) == range.server_indent {
            if let Some((name, _)) = parse_yaml_key_value(stripped.trim()) {
                header_indices.push((idx, name));
            }
        }
    }

    let mut out = Vec::with_capacity(header_indices.len());
    for (pos, (start, name)) in header_indices.iter().enumerate() {
        let end = header_indices
            .get(pos + 1)
            .map(|(next_idx, _)| *next_idx)
            .unwrap_or(range.section_end);
        let mut field_indent = range.server_indent + 2;
        for &line in &lines[*start + 1..end] {
            let stripped = strip_yaml_comment_outside_quotes(line);
            if !stripped.trim().is_empty() {
                field_indent = leading_spaces(line);
                break;
            }
        }
        let mut cmd = None;
        let mut args_span = None;
        let mut args = Vec::new();
        let mut args_valid = true;
        let mut i = *start + 1;
        while i < end {
            let line = lines[i];
            let stripped = strip_yaml_comment_outside_quotes(line);
            if stripped.trim().is_empty() {
                i += 1;
                continue;
            }
            let indent = leading_spaces(line);
            if indent == field_indent {
                if let Some((key, val)) = parse_yaml_key_value(stripped.trim()) {
                    if key == "cmd" || key == "command" {
                        let parsed = parse_yaml_scalar(val);
                        if !parsed.trim().is_empty() {
                            cmd = Some(parsed);
                        }
                    } else if key == "args" {
                        let span_start = i;
                        let mut span_end = i + 1;
                        if !val.is_empty() {
                            if let Some(arr) = parse_yaml_inline_array(val) {
                                args = arr;
                            } else if val != "[]" {
                                args_valid = false;
                            }
                        } else {
                            let mut j = i + 1;
                            let mut parsed_items = Vec::new();
                            while j < end {
                                let sub = lines[j];
                                let sub_stripped = strip_yaml_comment_outside_quotes(sub);
                                if sub_stripped.trim().is_empty() {
                                    j += 1;
                                    continue;
                                }
                                let sub_indent = leading_spaces(sub);
                                let sub_trimmed = sub_stripped.trim();
                                let is_seq_item =
                                    sub_trimmed == "-" || sub_trimmed.starts_with("- ");
                                if sub_indent > field_indent
                                    || (sub_indent == field_indent && is_seq_item)
                                {
                                    if let Some(after_dash) = sub_trimmed.strip_prefix("- ") {
                                        parsed_items.push(parse_yaml_scalar(after_dash));
                                    } else if sub_trimmed == "-" {
                                        args_valid = false;
                                    }
                                    span_end = j + 1;
                                    j += 1;
                                } else {
                                    break;
                                }
                            }
                            args = parsed_items;
                            i = span_end;
                            args_span = Some((span_start, span_end));
                            continue;
                        }
                        args_span = Some((span_start, span_end));
                    }
                }
            }
            i += 1;
        }
        out.push(ParsedGooseExt {
            name: name.clone(),
            start: *start,
            end,
            cmd,
            args_span,
            args,
            args_valid,
        });
    }
    out
}

fn find_yaml_key_header(lines: &[&str], key_name: &str) -> Option<(usize, String)> {
    for (idx, &line) in lines.iter().enumerate() {
        let stripped = strip_yaml_comment_outside_quotes(line);
        if stripped.trim().is_empty() || leading_spaces(line) != 0 {
            continue;
        }
        if let Some((k, val)) = parse_yaml_key_value(stripped.trim()) {
            if k == key_name {
                return Some((idx, val.to_string()));
            }
        }
    }
    None
}

fn format_goose_extension_block(
    child_indent: usize,
    field_indent: usize,
    monaa_bin: &str,
) -> Result<Vec<String>, GuardError> {
    let c_pad = " ".repeat(child_indent);
    let f_pad = " ".repeat(field_indent);
    let quoted_bin = format_yaml_double_quoted(monaa_bin)?;
    Ok(vec![
        format!("{c_pad}monaa-guard:"),
        format!("{f_pad}enabled: true"),
        format!("{f_pad}type: stdio"),
        format!("{f_pad}name: monaa-guard"),
        format!("{f_pad}cmd: {quoted_bin}"),
        format!("{f_pad}args: [\"mcp\", \"--compact-schema\"]"),
    ])
}

fn transform_goose_yaml(
    raw: &str,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    let trailing_newline = raw.ends_with('\n');
    let mut stats = TransformStats::default();
    let lines: Vec<&str> = raw.lines().collect();

    match mode {
        TransformMode::Wrap { monaa_bin, .. } => {
            if raw.trim().is_empty() {
                let mut block = vec![format!("{servers_key}:")];
                block.extend(format_goose_extension_block(2, 4, monaa_bin)?);
                let mut out = block.join("\n");
                out.push('\n');
                stats.wrapped.push("monaa-guard".to_string());
                stats.changed = true;
                return Ok((out, stats));
            }

            if let Some((section_header, range)) = find_yaml_servers_section(&lines, servers_key) {
                let existing = parse_goose_yaml_extensions(&lines, section_header, &range);
                if let Some(self_ext) = existing.iter().find(|e| is_self_server_name(&e.name)) {
                    if self_ext.name == "monaa-guard"
                        && self_ext.cmd.as_deref().is_some_and(is_monaa_guard_binary)
                        && self_ext.args_valid
                        && is_legacy_bare_mcp_args(&self_ext.args)
                    {
                        if let Some((a_start, a_end)) = self_ext.args_span {
                            let pad = " ".repeat(leading_spaces(lines[a_start]));
                            let mut owned: Vec<String> =
                                lines.iter().map(|s| (*s).to_string()).collect();
                            owned.splice(
                                a_start..a_end,
                                std::iter::once(format!(
                                    "{pad}args: [\"mcp\", \"--compact-schema\"]"
                                )),
                            );
                            let mut out = owned.join("\n");
                            if trailing_newline || !out.ends_with('\n') {
                                out.push('\n');
                            }
                            stats.wrapped.push("monaa-guard".to_string());
                            stats.changed = true;
                            return Ok((out, stats));
                        }
                    }
                    stats
                        .skipped_already_wrapped
                        .push("monaa-guard".to_string());
                    return Ok((raw.to_string(), stats));
                }
                let mut field_indent = range.server_indent + 2;
                for ext in &existing {
                    for &line in &lines[ext.start + 1..ext.end] {
                        let s = strip_yaml_comment_outside_quotes(line);
                        if !s.trim().is_empty() {
                            let ind = leading_spaces(line);
                            if ind > range.server_indent {
                                field_indent = ind;
                            }
                            break;
                        }
                    }
                    if field_indent > range.server_indent {
                        break;
                    }
                }
                let mut insert_at = range.section_end;
                while insert_at > section_header + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                let block =
                    format_goose_extension_block(range.server_indent, field_indent, monaa_bin)?;
                let mut owned: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
                owned.splice(insert_at..insert_at, block);
                let mut out = owned.join("\n");
                if trailing_newline || !out.ends_with('\n') {
                    out.push('\n');
                }
                stats.wrapped.push("monaa-guard".to_string());
                stats.changed = true;
                return Ok((out, stats));
            }

            let mut owned: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
            if let Some((header_idx, val)) = find_yaml_key_header(&lines, servers_key) {
                if val.trim() == "{}"
                    || val.trim().eq_ignore_ascii_case("null")
                    || val.trim() == "~"
                {
                    owned[header_idx] = format!("{servers_key}:");
                } else if !val.is_empty() {
                    return Err(GuardError::Config(format!(
                        "unexpected inline scalar `{val}` under Goose `{servers_key}`"
                    )));
                }
                let block = format_goose_extension_block(2, 4, monaa_bin)?;
                owned.splice(header_idx + 1..header_idx + 1, block);
            } else {
                if !owned.is_empty() && !owned.last().is_some_and(|l| l.trim().is_empty()) {
                    owned.push(String::new());
                }
                owned.push(format!("{servers_key}:"));
                owned.extend(format_goose_extension_block(2, 4, monaa_bin)?);
            }
            let mut out = owned.join("\n");
            if trailing_newline || !out.ends_with('\n') {
                out.push('\n');
            }
            stats.wrapped.push("monaa-guard".to_string());
            stats.changed = true;
            Ok((out, stats))
        }
        TransformMode::Unwrap => {
            let Some((section_header, range)) = find_yaml_servers_section(&lines, servers_key)
            else {
                return Ok((raw.to_string(), stats));
            };
            let existing = parse_goose_yaml_extensions(&lines, section_header, &range);
            let Some(monaa_ext) = existing.into_iter().find(|e| e.name == "monaa-guard") else {
                return Ok((raw.to_string(), stats));
            };
            let mut owned: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
            owned.drain(monaa_ext.start..monaa_ext.end);
            let mut out = owned.join("\n");
            if trailing_newline || !out.ends_with('\n') {
                out.push('\n');
            }
            stats.unwrapped.push("monaa-guard".to_string());
            stats.changed = true;
            Ok((out, stats))
        }
    }
}

/// Read-only summary of detected IDE/agent configs and current `monaa-guard` protection coverage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupCoverage {
    pub detected_targets: usize,
    pub protected_targets: usize,
    pub unprotected_agents: Vec<String>,
    pub claude_dir_present: bool,
    pub claude_hooks_configured: bool,
    pub policy_or_shards_present: bool,
}

fn target_is_protected(target: &AgentTarget, raw: &str) -> bool {
    if let Some(kind) = ide_merge_kind(target) {
        return detect_merge_binary(raw, kind, target.servers_key)
            .ok()
            .flatten()
            .is_some();
    }
    match target.format {
        ConfigFormat::Json | ConfigFormat::Jsonc => {
            let Ok(root) = parse_json_or_jsonc(raw, target.format) else {
                return false;
            };
            let Some(servers) = root.get(target.servers_key).and_then(JsonValue::as_object) else {
                return false;
            };
            servers.iter().any(|(name, v)| {
                let cmd = v
                    .as_object()
                    .and_then(|o| o.get("command"))
                    .and_then(JsonValue::as_str);
                cmd.is_some_and(is_monaa_guard_binary) || is_self_server_name(name)
            })
        }
        ConfigFormat::Toml => {
            let Ok(root) = toml::from_str::<toml::Table>(raw) else {
                return false;
            };
            let Some(servers) = root.get(target.servers_key).and_then(toml::Value::as_table) else {
                return false;
            };
            servers.iter().any(|(name, v)| {
                let cmd = v
                    .as_table()
                    .and_then(|t| t.get("command"))
                    .and_then(toml::Value::as_str);
                cmd.is_some_and(is_monaa_guard_binary) || is_self_server_name(name)
            })
        }
        ConfigFormat::Yaml => {
            let lines: Vec<&str> = raw.lines().collect();
            let Some((hdr, range)) = find_yaml_servers_section(&lines, target.servers_key) else {
                return false;
            };
            let servers = parse_yaml_servers(&lines, hdr, &range);
            servers.iter().any(|s| {
                s.cmd.as_deref().is_some_and(is_monaa_guard_binary) || is_self_server_name(&s.name)
            })
        }
    }
}

/// Inspects installed local AI agent configs without mutating disk (used by `monaa-guard audit`).
pub fn inspect_setup_coverage(home: &Path, project_dir: Option<&Path>) -> SetupCoverage {
    let targets = candidate_agent_targets(home, project_dir, false);
    let mut detected_targets = 0usize;
    let mut protected_targets = 0usize;
    let mut unprotected_agents = Vec::new();

    for target in targets {
        let exists = target.path.is_file();
        let dir_only = !exists && should_create_missing_target(&target);
        if !exists && !dir_only {
            continue;
        }
        detected_targets = detected_targets.saturating_add(1);
        if exists {
            if let Ok(raw) = fs::read_to_string(&target.path) {
                if target_is_protected(&target, &raw) {
                    protected_targets = protected_targets.saturating_add(1);
                    continue;
                }
            }
        }
        if !unprotected_agents.iter().any(|a| a == target.agent) {
            unprotected_agents.push(target.agent.to_string());
        }
    }

    let claude_dir = home.join(".claude");
    let claude_dir_present = claude_dir.is_dir();
    let claude_hooks_configured = fs::read_to_string(claude_dir.join("settings.json"))
        .map(|s| s.contains("monaa-guard") && s.contains("hook"))
        .unwrap_or(false);

    let shards_present = fs::read_dir(home.join(".monaa").join("shards"))
        .map(|mut it| it.next().is_some())
        .unwrap_or(false);
    let savings_present = home.join(".monaa-guard").join("savings.json").is_file();
    let project_policy = project_dir.is_some_and(|p| p.join("monaa-guard.toml").is_file());

    SetupCoverage {
        detected_targets,
        protected_targets,
        unprotected_agents,
        claude_dir_present,
        claude_hooks_configured,
        policy_or_shards_present: shards_present || savings_present || project_policy,
    }
}

/// Returns unique server names across all discovered targets for quick inspection.
pub fn wrapped_server_names(report: &SetupReport) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for t in &report.targets {
        for name in &t.wrapped_servers {
            set.insert(name.clone());
        }
    }
    set
}

#[cfg(test)]
mod antigravity_path_tests {
    use super::resolve_antigravity_mcp_configs_from;
    use std::fs;
    use std::path::PathBuf;

    fn unique_temp_home(tag: &str) -> Result<PathBuf, std::io::Error> {
        let dir =
            std::env::temp_dir().join(format!("monaa_ag_cfg_test_{}_{}", tag, std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn resolves_existing_gemini_config_only() -> Result<(), Box<dyn std::error::Error>> {
        let home = unique_temp_home("config_only")?;
        let cfg = home.join(".gemini").join("config").join("mcp_config.json");
        if let Some(parent) = cfg.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&cfg, "{}")?;

        let resolved = resolve_antigravity_mcp_configs_from(&home);
        assert_eq!(resolved, vec![cfg]);
        fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn resolves_existing_gemini_antigravity_only() -> Result<(), Box<dyn std::error::Error>> {
        let home = unique_temp_home("ag_only")?;
        let cfg = home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json");
        if let Some(parent) = cfg.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&cfg, "{}")?;

        let resolved = resolve_antigravity_mcp_configs_from(&home);
        assert_eq!(resolved, vec![cfg]);
        fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn resolves_both_when_both_files_exist() -> Result<(), Box<dyn std::error::Error>> {
        let home = unique_temp_home("both_files")?;
        let cfg_a = home.join(".gemini").join("config").join("mcp_config.json");
        let cfg_b = home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json");
        if let Some(p) = cfg_a.parent() {
            fs::create_dir_all(p)?;
        }
        if let Some(p) = cfg_b.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&cfg_a, "{}")?;
        fs::write(&cfg_b, "{}")?;

        let resolved = resolve_antigravity_mcp_configs_from(&home);
        assert_eq!(resolved, vec![cfg_a, cfg_b]);
        fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn falls_back_to_primary_config_on_fresh_install() -> Result<(), Box<dyn std::error::Error>> {
        let home = unique_temp_home("fresh_install")?;
        let expected = home.join(".gemini").join("config").join("mcp_config.json");

        let resolved = resolve_antigravity_mcp_configs_from(&home);
        assert_eq!(resolved, vec![expected]);
        fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn seatbelt_wraps_target_server_only_and_protects_claudeignore(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = unique_temp_home("seatbelt_graphify")?;
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&proj)?;
        fs::write(
            proj.join(".mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "graphify": { "command": "uvx", "args": ["graphifyy", "mcp"] },
                    "sibling": { "command": "node", "args": ["srv.js"] }
                }
            })
            .to_string(),
        )?;

        let report = super::run_setup(&super::SetupOptions {
            project: true,
            home_dir: Some(home),
            project_dir: Some(proj.clone()),
            binary_path: Some(PathBuf::from("/usr/local/bin/monaa-guard")),
            seatbelt: Some("graphify".to_string()),
            ..Default::default()
        })?;
        assert!(report.claudeignore_updated.is_some());
        let updated: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(proj.join(".mcp.json"))?)?;
        assert_eq!(
            updated["mcpServers"]["graphify"]["command"],
            "/usr/local/bin/monaa-guard"
        );
        assert_eq!(updated["mcpServers"]["sibling"]["command"], "node");
        let cignore = fs::read_to_string(proj.join(".claudeignore"))?;
        assert!(cignore.contains("graphify-out/"));

        // Second run must keep .claudeignore idempotent
        let report2 = super::run_setup(&super::SetupOptions {
            project: true,
            home_dir: Some(root.join("home")),
            project_dir: Some(proj.clone()),
            binary_path: Some(PathBuf::from("/usr/local/bin/monaa-guard")),
            seatbelt: Some("graphify".to_string()),
            ..Default::default()
        })?;
        assert!(report2.claudeignore_updated.is_none());
        let cignore2 = fs::read_to_string(proj.join(".claudeignore"))?;
        assert_eq!(cignore2, cignore);

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}

#[cfg(test)]
mod compact_schema_setup_tests {
    use super::{
        backup_path_for, build_ide_merge_entry, run_setup,
        strip_jsonc_comments_and_trailing_commas, IdeMergeKind, SetupOptions, TargetAction,
    };
    use serde_json::Value as JsonValue;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Sandbox {
        root: PathBuf,
    }

    impl Sandbox {
        fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "monaa_compact_setup_{tag}_{}_{id}",
                std::process::id()
            ));
            if root.exists() {
                fs::remove_dir_all(&root)?;
            }
            fs::create_dir_all(&root)?;
            Ok(Self { root })
        }

        fn home(&self) -> PathBuf {
            self.root.join("home")
        }

        fn proj(&self) -> PathBuf {
            self.root.join("proj")
        }

        fn write(&self, path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
            if let Some(p) = path.parent() {
                fs::create_dir_all(p)?;
            }
            fs::write(path, content)?;
            Ok(())
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn build_ide_merge_entry_emits_compact_schema_across_all_kinds() {
        let bin = "/opt/monaa/bin/monaa-guard";
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::VsCodeCopilot, bin)["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::Zed, bin)["command"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::RooOrCline, bin)["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::McpServersMerge, bin)["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::ContinueYaml, bin)["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::Goose, bin)["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert_eq!(
            build_ide_merge_entry(IdeMergeKind::OpenCode, bin)["command"],
            serde_json::json!([bin, "mcp", "--compact-schema"])
        );
    }

    #[test]
    fn fresh_setup_writes_compact_schema_across_all_ide_formats_and_undo_cleans_all(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let sb = Sandbox::new("fresh_all")?;
        let home = sb.home();
        let proj = sb.proj();
        let bin = PathBuf::from("/opt/monaa/bin/monaa-guard");

        let vscode = proj.join(".vscode/mcp.json");
        let zed = proj.join(".zed/settings.json");
        let roo = proj.join(".roo/mcp.json");
        let opencode = proj.join("opencode.json");
        let cont = proj.join(".continue/mcpServers/monaa-guard.yaml");
        let qwen = proj.join(".qwen/settings.json");
        let gemini_proj = proj.join(".gemini/settings.json");
        let goose = home.join(".config/goose/config.yaml");

        sb.write(
            &vscode,
            "{\n  // vscode\n  \"servers\": {\n    \"sib\": { \"type\": \"stdio\", \"command\": \"node\" }\n  }\n}\n",
        )?;
        sb.write(
            &zed,
            "{\n  // zed\n  \"context_servers\": {\n    \"sib\": { \"command\": { \"path\": \"npx\", \"args\": [] } }\n  },\n}\n",
        )?;
        fs::create_dir_all(proj.join(".roo"))?;
        sb.write(&opencode, "{\n  \"mcp\": {\n    \"sib\": { \"type\": \"local\", \"command\": [\"echo\"], \"enabled\": true }\n  }\n}\n")?;
        fs::create_dir_all(proj.join(".continue/mcpServers"))?;
        sb.write(&qwen, "{\"mcpServers\":{\"sib\":{\"command\":\"node\"}}}\n")?;
        sb.write(&gemini_proj, "{\"theme\":\"Default\"}\n")?;
        sb.write(
            &goose,
            "provider: anthropic\nextensions:\n  sib:\n    type: stdio\n    cmd: echo\n",
        )?;

        let report = run_setup(&SetupOptions {
            project: true,
            home_dir: Some(home.clone()),
            project_dir: Some(proj.clone()),
            binary_path: Some(bin.clone()),
            ..Default::default()
        })?;
        assert!(report.targets.len() >= 8);
        assert!(report
            .targets
            .iter()
            .all(|t| t.action == TargetAction::Wrapped));

        let vscode_json: JsonValue = serde_json::from_str(
            &strip_jsonc_comments_and_trailing_commas(&fs::read_to_string(&vscode)?),
        )?;
        assert_eq!(
            vscode_json["servers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let zed_json: JsonValue = serde_json::from_str(&strip_jsonc_comments_and_trailing_commas(
            &fs::read_to_string(&zed)?,
        ))?;
        assert_eq!(
            zed_json["context_servers"]["monaa-guard"]["command"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let roo_json: JsonValue = serde_json::from_str(&fs::read_to_string(&roo)?)?;
        assert_eq!(
            roo_json["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let oc_json: JsonValue = serde_json::from_str(&fs::read_to_string(&opencode)?)?;
        assert_eq!(
            oc_json["mcp"]["monaa-guard"]["command"],
            serde_json::json!(["/opt/monaa/bin/monaa-guard", "mcp", "--compact-schema"])
        );

        let cont_txt = fs::read_to_string(&cont)?;
        assert!(
            cont_txt.contains("    args:\n      - mcp\n      - --compact-schema\n"),
            "unexpected continue yaml:\n{cont_txt}"
        );

        let qwen_json: JsonValue = serde_json::from_str(&fs::read_to_string(&qwen)?)?;
        assert_eq!(
            qwen_json["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let gem_json: JsonValue = serde_json::from_str(&fs::read_to_string(&gemini_proj)?)?;
        assert_eq!(
            gem_json["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let goose_txt = fs::read_to_string(&goose)?;
        assert!(
            goose_txt.contains("args: [\"mcp\", \"--compact-schema\"]"),
            "unexpected goose yaml:\n{goose_txt}"
        );

        // Repeat run must be idempotent (0 mutations, 0 backups created, byte-identical files)
        let snapshot_before: Vec<(PathBuf, String)> = [
            &vscode,
            &zed,
            &roo,
            &opencode,
            &cont,
            &qwen,
            &gemini_proj,
            &goose,
        ]
        .iter()
        .map(|p| Ok(((*p).clone(), fs::read_to_string(p)?)))
        .collect::<Result<Vec<_>, std::io::Error>>()?;
        let repeat = run_setup(&SetupOptions {
            project: true,
            home_dir: Some(home.clone()),
            project_dir: Some(proj.clone()),
            binary_path: Some(bin.clone()),
            ..Default::default()
        })?;
        assert!(repeat.targets.iter().all(|t| matches!(
            t.action,
            TargetAction::AlreadyWrapped | TargetAction::Unchanged
        ) && !t.backup_created
            && t.wrapped_servers.is_empty()));
        for (path, prev) in snapshot_before {
            assert_eq!(
                fs::read_to_string(&path)?,
                prev,
                "repeat mutated {}",
                path.display()
            );
        }

        // Undo restores/removes cleanly even with post-setup user additions (in-place unwrap!)
        for f in [&vscode, &zed, &opencode, &qwen, &gemini_proj] {
            let mut s = fs::read_to_string(f)?;
            if !s.ends_with('\n') {
                s.push('\n');
            }
            // Append harmless JSONC comment or JSON key check: delete .bak for in-place unwrap path
            let _ = fs::remove_file(backup_path_for(f));
        }
        let _ = fs::remove_file(backup_path_for(&goose));

        let undo = run_setup(&SetupOptions {
            undo: true,
            project: true,
            home_dir: Some(home),
            project_dir: Some(proj),
            binary_path: Some(bin),
            ..Default::default()
        })?;
        assert!(undo.targets.iter().all(|t| matches!(
            t.action,
            TargetAction::UnwrappedInPlace | TargetAction::RestoredFromBackup
        )));

        let vscode_after: JsonValue = serde_json::from_str(
            &strip_jsonc_comments_and_trailing_commas(&fs::read_to_string(&vscode)?),
        )?;
        assert!(vscode_after["servers"].get("monaa-guard").is_none());
        let zed_after: JsonValue = serde_json::from_str(
            &strip_jsonc_comments_and_trailing_commas(&fs::read_to_string(&zed)?),
        )?;
        assert!(zed_after["context_servers"].get("monaa-guard").is_none());
        let roo_after: JsonValue = serde_json::from_str(&fs::read_to_string(&roo)?)?;
        assert!(roo_after["mcpServers"].get("monaa-guard").is_none());
        let oc_after: JsonValue = serde_json::from_str(&fs::read_to_string(&opencode)?)?;
        assert!(oc_after["mcp"].get("monaa-guard").is_none());
        let qwen_after: JsonValue = serde_json::from_str(&fs::read_to_string(&qwen)?)?;
        assert!(qwen_after["mcpServers"].get("monaa-guard").is_none());
        let gem_after: JsonValue = serde_json::from_str(&fs::read_to_string(&gemini_proj)?)?;
        assert!(gem_after["mcpServers"].get("monaa-guard").is_none());
        let cont_after = fs::read_to_string(&cont)?;
        assert!(!cont_after.contains("monaa-guard"));
        let goose_after = fs::read_to_string(&goose)?;
        assert!(!goose_after.contains("monaa-guard"));

        Ok(())
    }

    #[test]
    fn rerun_setup_upgrades_legacy_mcp_entries_and_undo_removes_legacy_entries(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let sb = Sandbox::new("upgrade_legacy")?;
        let home = sb.home();
        let proj = sb.proj();
        let bin = PathBuf::from("/opt/monaa/bin/monaa-guard");

        let vscode = proj.join(".vscode/mcp.json");
        let zed = proj.join(".zed/settings.json");
        let roo = proj.join(".roo/mcp.json");
        let opencode = proj.join("opencode.json");
        let cont = proj.join(".continue/mcpServers/monaa-guard.yaml");
        let qwen = proj.join(".qwen/settings.json");
        let proj_mcp = proj.join(".mcp.json");
        let codex = home.join(".codex/config.toml");
        let hermes = home.join(".hermes/config.yaml");
        let goose = home.join(".config/goose/config.yaml");

        sb.write(&vscode, "{\n  // keep\n  \"servers\": {\n    \"monaa-guard\": { \"type\": \"stdio\", \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&zed, "{\n  // keep\n  \"context_servers\": {\n    \"monaa-guard\": { \"command\": { \"path\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] } }\n  }\n}\n")?;
        sb.write(&roo, "{\n  \"mcpServers\": {\n    \"monaa-guard\": { \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&opencode, "{\n  \"mcp\": {\n    \"monaa-guard\": { \"type\": \"local\", \"command\": [\"/opt/monaa/bin/monaa-guard\", \"mcp\"], \"enabled\": true }\n  }\n}\n")?;
        sb.write(&cont, "name: monaa-guard\nversion: 0.0.1\nschema: v1\nmcpServers:\n  - name: monaa-guard\n    command: \"/opt/monaa/bin/monaa-guard\"\n    args:\n      - mcp\n")?;
        sb.write(&qwen, "{\n  \"mcpServers\": {\n    \"monaa-guard\": { \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&proj_mcp, "{\n  \"mcpServers\": {\n    \"monaa-guard\": { \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&codex, "[mcp_servers.monaa-guard]\ncommand = \"/opt/monaa/bin/monaa-guard\"\nargs = [\"mcp\"]\n")?;
        sb.write(&hermes, "mcp_servers:\n  monaa-guard:\n    command: \"/opt/monaa/bin/monaa-guard\"\n    args: [\"mcp\"]\n")?;
        sb.write(&goose, "extensions:\n  monaa-guard:\n    enabled: true\n    type: stdio\n    name: monaa-guard\n    cmd: \"/opt/monaa/bin/monaa-guard\"\n    args: [\"mcp\"]\n")?;

        // First test undo directly on legacy `["mcp"]` IDE merge entries without .bak
        let undo_legacy = run_setup(&SetupOptions {
            undo: true,
            project: true,
            home_dir: Some(home.clone()),
            project_dir: Some(proj.clone()),
            binary_path: Some(bin.clone()),
            ..Default::default()
        })?;
        assert!(!undo_legacy.targets.is_empty());
        let vscode_u: JsonValue = serde_json::from_str(&strip_jsonc_comments_and_trailing_commas(
            &fs::read_to_string(&vscode)?,
        ))?;
        assert!(vscode_u["servers"].get("monaa-guard").is_none());
        let oc_u: JsonValue = serde_json::from_str(&fs::read_to_string(&opencode)?)?;
        assert!(oc_u["mcp"].get("monaa-guard").is_none());
        assert!(!fs::read_to_string(&cont)?.contains("monaa-guard"));
        assert!(!fs::read_to_string(&goose)?.contains("monaa-guard"));

        // Re-seed legacy `["mcp"]` entries and test re-run upgrade -> `["mcp", "--compact-schema"]`
        sb.write(&vscode, "{\n  // keep\n  \"servers\": {\n    \"monaa-guard\": { \"type\": \"stdio\", \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&zed, "{\n  // keep\n  \"context_servers\": {\n    \"monaa-guard\": { \"command\": { \"path\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] } }\n  }\n}\n")?;
        sb.write(&roo, "{\n  \"mcpServers\": {\n    \"monaa-guard\": { \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&opencode, "{\n  \"mcp\": {\n    \"monaa-guard\": { \"type\": \"local\", \"command\": [\"/opt/monaa/bin/monaa-guard\", \"mcp\"], \"enabled\": true }\n  }\n}\n")?;
        sb.write(&cont, "name: monaa-guard\nversion: 0.0.1\nschema: v1\nmcpServers:\n  - name: monaa-guard\n    command: \"/opt/monaa/bin/monaa-guard\"\n    args:\n      - mcp\n")?;
        sb.write(&qwen, "{\n  \"mcpServers\": {\n    \"monaa-guard\": { \"command\": \"/opt/monaa/bin/monaa-guard\", \"args\": [\"mcp\"] }\n  }\n}\n")?;
        sb.write(&goose, "extensions:\n  monaa-guard:\n    enabled: true\n    type: stdio\n    name: monaa-guard\n    cmd: \"/opt/monaa/bin/monaa-guard\"\n    args: [\"mcp\"]\n")?;

        let upgraded = run_setup(&SetupOptions {
            project: true,
            home_dir: Some(home.clone()),
            project_dir: Some(proj.clone()),
            binary_path: Some(bin.clone()),
            ..Default::default()
        })?;
        assert!(upgraded
            .targets
            .iter()
            .all(|t| t.action == TargetAction::Wrapped));

        let vscode_v: JsonValue = serde_json::from_str(&strip_jsonc_comments_and_trailing_commas(
            &fs::read_to_string(&vscode)?,
        ))?;
        assert_eq!(
            vscode_v["servers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert!(fs::read_to_string(&vscode)?.contains("// keep"));

        let zed_v: JsonValue = serde_json::from_str(&strip_jsonc_comments_and_trailing_commas(
            &fs::read_to_string(&zed)?,
        ))?;
        assert_eq!(
            zed_v["context_servers"]["monaa-guard"]["command"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );

        let roo_v: JsonValue = serde_json::from_str(&fs::read_to_string(&roo)?)?;
        assert_eq!(
            roo_v["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        assert!(roo_v["mcpServers"]["monaa-guard"]["alwaysAllow"].is_array());

        let oc_v: JsonValue = serde_json::from_str(&fs::read_to_string(&opencode)?)?;
        assert_eq!(
            oc_v["mcp"]["monaa-guard"]["command"],
            serde_json::json!(["/opt/monaa/bin/monaa-guard", "mcp", "--compact-schema"])
        );

        assert!(fs::read_to_string(&cont)?.contains("- --compact-schema"));
        let qwen_v: JsonValue = serde_json::from_str(&fs::read_to_string(&qwen)?)?;
        assert_eq!(
            qwen_v["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        let proj_mcp_v: JsonValue = serde_json::from_str(&fs::read_to_string(&proj_mcp)?)?;
        assert_eq!(
            proj_mcp_v["mcpServers"]["monaa-guard"]["args"],
            serde_json::json!(["mcp", "--compact-schema"])
        );
        let codex_v: toml::Table = toml::from_str(&fs::read_to_string(&codex)?)?;
        assert_eq!(
            codex_v["mcp_servers"]["monaa-guard"]["args"],
            toml::Value::Array(vec![
                toml::Value::String("mcp".to_string()),
                toml::Value::String("--compact-schema".to_string())
            ])
        );
        assert!(fs::read_to_string(&hermes)?.contains("args: [\"mcp\", \"--compact-schema\"]"));
        assert!(fs::read_to_string(&goose)?.contains("args: [\"mcp\", \"--compact-schema\"]"));

        // Second run is idempotent (0 mutations, 0 backups created)
        let snapshot_upgraded: Vec<(PathBuf, String)> = [
            &vscode, &zed, &roo, &opencode, &cont, &qwen, &proj_mcp, &codex, &hermes, &goose,
        ]
        .iter()
        .map(|p| Ok(((*p).clone(), fs::read_to_string(p)?)))
        .collect::<Result<Vec<_>, std::io::Error>>()?;
        let second = run_setup(&SetupOptions {
            project: true,
            home_dir: Some(home),
            project_dir: Some(proj),
            binary_path: Some(bin),
            ..Default::default()
        })?;
        assert!(second.targets.iter().all(|t| matches!(
            t.action,
            TargetAction::AlreadyWrapped | TargetAction::Unchanged
        ) && !t.backup_created
            && t.wrapped_servers.is_empty()));
        for (path, prev) in snapshot_upgraded {
            assert_eq!(
                fs::read_to_string(&path)?,
                prev,
                "repeat mutated {}",
                path.display()
            );
        }

        Ok(())
    }
}
