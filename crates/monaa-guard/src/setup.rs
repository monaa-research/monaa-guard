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
    Toml,
    Yaml,
}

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
    /// Explicit home root override (also checks `MONAA_SETUP_HOME_OVERRIDE`).
    pub home_dir: Option<PathBuf>,
    /// Optional binary path override for deterministic testing.
    pub binary_path: Option<PathBuf>,
    /// Optional project directory override for `--project` (`./.mcp.json`).
    pub project_dir: Option<PathBuf>,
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
    targets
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
    let project_dir = if options.project {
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
    };

    for target in candidates {
        let bak_path = backup_path_for(&target.path);
        let exists = target.path.is_file();
        let bak_exists = bak_path.is_file();
        if !exists && !(options.undo && bak_exists) {
            continue;
        }
        let target_report = if options.undo {
            process_undo_target(&target, &bak_path, options)?
        } else {
            process_wrap_target(&target, &bak_path, &monaa_bin, options)?
        };
        report.targets.push(target_report);
    }

    Ok(report)
}

fn process_wrap_target(
    target: &AgentTarget,
    bak_path: &Path,
    monaa_bin: &str,
    options: &SetupOptions,
) -> Result<TargetReport, GuardError> {
    let raw = fs::read_to_string(&target.path)?;
    let (updated, stats) = transform_config(
        &raw,
        target.format,
        target.servers_key,
        TransformMode::Wrap {
            monaa_bin,
            recoverable: options.recoverable,
        },
    )?;

    if !stats.changed || updated == raw {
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
    if !bak_path.exists() {
        write_atomic_with_mode(bak_path, &raw, Some(&target.path))?;
        backup_created = true;
    }
    write_atomic_with_mode(&target.path, &updated, Some(&target.path))?;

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
        let matches_unmodified = options.force
            || is_unmodified_since_setup(
                &current_raw,
                &bak_raw,
                target.format,
                target.servers_key,
            )?;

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
        let (unwrapped, stats) = transform_config(
            &current_raw,
            target.format,
            target.servers_key,
            TransformMode::Unwrap,
        )?;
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
    let (unwrapped, stats) = transform_config(
        &current_raw,
        target.format,
        target.servers_key,
        TransformMode::Unwrap,
    )?;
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

fn is_unmodified_since_setup(
    current_raw: &str,
    bak_raw: &str,
    format: ConfigFormat,
    servers_key: &str,
) -> Result<bool, GuardError> {
    let Some((monaa_bin, recoverable)) = detect_wrap_params(current_raw, format, servers_key)?
    else {
        return Ok(false);
    };
    let (expected_wrapped, _) = transform_config(
        bak_raw,
        format,
        servers_key,
        TransformMode::Wrap {
            monaa_bin: &monaa_bin,
            recoverable,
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
        ConfigFormat::Json => {
            let root: JsonValue = serde_json::from_str(raw)
                .map_err(|e| GuardError::Config(format!("failed to parse JSON MCP config: {e}")))?;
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
    },
    Unwrap,
}

fn transform_config(
    raw: &str,
    format: ConfigFormat,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    match format {
        ConfigFormat::Json => transform_json_config(raw, servers_key, mode),
        ConfigFormat::Toml => transform_toml_config(raw, servers_key, mode),
        ConfigFormat::Yaml => transform_yaml_config(raw, servers_key, mode),
    }
}

fn transform_json_config(
    raw: &str,
    servers_key: &str,
    mode: TransformMode<'_>,
) -> Result<(String, TransformStats), GuardError> {
    let mut root: JsonValue = serde_json::from_str(raw)
        .map_err(|e| GuardError::Config(format!("invalid JSON MCP config: {e}")))?;
    let mut stats = TransformStats::default();
    let Some(servers) = root.get_mut(servers_key).and_then(JsonValue::as_object_mut) else {
        return Ok((raw.to_string(), stats));
    };

    for (name, val) in servers.iter_mut() {
        if is_self_server_name(name) {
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
            } => {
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
            } => {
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
            } => {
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
}
