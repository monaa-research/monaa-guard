use serde::Serialize;

use crate::error::GuardError;

/// Native configuration or runtime integration mode for a supported AI client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum IntegrationMode {
    #[serde(rename = "mcp_json")]
    McpJson,
    #[serde(rename = "vscode_servers")]
    VsCodeServers,
    #[serde(rename = "zed_jsonc")]
    ZedJsonc,
    #[serde(rename = "opencode_json")]
    OpencodeJson,
    #[serde(rename = "yaml_ext")]
    YamlExt,
    #[serde(rename = "continue_yaml")]
    ContinueYaml,
    #[serde(rename = "proxy_wrap")]
    ProxyWrap,
    #[serde(rename = "remote_http")]
    RemoteHttp,
}

impl IntegrationMode {
    /// Short display label used in `setup --list-agents`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::McpJson => "mcp_json",
            Self::VsCodeServers => "vscode_servers",
            Self::ZedJsonc => "zed_jsonc",
            Self::OpencodeJson => "opencode_json",
            Self::YamlExt => "yaml_ext",
            Self::ContinueYaml => "continue_yaml",
            Self::ProxyWrap => "proxy_wrap",
            Self::RemoteHttp => "remote_http",
        }
    }
}

/// Static descriptor for a supported local, CLI, desktop, or remote AI agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentProfile {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub integration_mode: IntegrationMode,
    pub config_hint: &'static str,
    pub auto_setup: bool,
    pub offline_audit_logs: bool,
    pub wrap_command: Option<&'static str>,
    pub wrap_supported: bool,
    pub transport: &'static str,
}

#[derive(Serialize)]
struct AgentRegistryPayload {
    schema: &'static str,
    count: usize,
    agents: &'static [AgentProfile],
}

static AGENT_PROFILES: &[AgentProfile] = &[
    AgentProfile {
        id: "claude-code",
        name: "Claude Code",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: ".mcp.json / ~/.claude.json + .claude/settings.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("claude"),
        wrap_supported: true,
        transport: "stdio+hooks",
    },
    AgentProfile {
        id: "cursor",
        name: "Cursor",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::McpJson,
        config_hint: ".cursor/mcp.json / ~/.cursor/mcp.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("cursor"),
        wrap_supported: true,
        transport: "stdio+hooks",
    },
    AgentProfile {
        id: "vscode-copilot",
        name: "VS Code Copilot",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::VsCodeServers,
        config_hint: ".vscode/mcp.json / User/mcp.json (servers)",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("code"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "windsurf",
        name: "Windsurf",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.codeium/windsurf/mcp_config.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("windsurf"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "zed",
        name: "Zed",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::ZedJsonc,
        config_hint: ".zed/settings.json / ~/.config/zed/settings.json (context_servers)",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("zed"),
        wrap_supported: true,
        transport: "stdio-jsonc",
    },
    AgentProfile {
        id: "cline",
        name: "Cline",
        category: "IDE Extension",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "cline_mcp_settings.json / VS Code globalStorage (alwaysAllow)",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio+alwaysAllow",
    },
    AgentProfile {
        id: "roo-code",
        name: "Roo Code",
        category: "IDE Extension",
        integration_mode: IntegrationMode::McpJson,
        config_hint: ".roo/mcp.json / VS Code globalStorage (alwaysAllow)",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio+alwaysAllow",
    },
    AgentProfile {
        id: "kilo-code",
        name: "Kilo Code",
        category: "IDE Extension",
        integration_mode: IntegrationMode::McpJson,
        config_hint: ".kilocode/mcp.json / VS Code globalStorage (alwaysAllow)",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("kilocode"),
        wrap_supported: true,
        transport: "stdio+alwaysAllow",
    },
    AgentProfile {
        id: "continue",
        name: "Continue.dev",
        category: "IDE Extension",
        integration_mode: IntegrationMode::ContinueYaml,
        config_hint: ".continue/mcpServers/monaa-guard.yaml",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio-yaml",
    },
    AgentProfile {
        id: "trae",
        name: "Trae",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.trae/mcp.json / .trae/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("trae"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "jetbrains",
        name: "JetBrains AI / Junie",
        category: "IDE / Editor",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.config/JetBrains/mcp.json / .idea/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "amazon-q",
        name: "Amazon Q Developer",
        category: "IDE / CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.aws/amazonq/mcp.json / .amazonq/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("q"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "antigravity",
        name: "Google Antigravity",
        category: "IDE / Agent",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.gemini/config/mcp_config.json / ~/.gemini/antigravity/mcp_config.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("agy"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "codex",
        name: "Codex CLI",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::ProxyWrap,
        config_hint: "~/.codex/config.toml & monaa-guard wrap codex",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("codex"),
        wrap_supported: true,
        transport: "toml+loopback",
    },
    AgentProfile {
        id: "goose",
        name: "Block Goose",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::YamlExt,
        config_hint: "~/.config/goose/config.yaml (extensions:)",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("goose"),
        wrap_supported: true,
        transport: "yaml-extensions",
    },
    AgentProfile {
        id: "gemini-cli",
        name: "Gemini CLI",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: ".gemini/settings.json / ~/.gemini/settings.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("gemini"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "opencode",
        name: "OpenCode",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::OpencodeJson,
        config_hint: "opencode.json / ~/.config/opencode/opencode.json (mcp)",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("opencode"),
        wrap_supported: true,
        transport: "stdio-mcp-array",
    },
    AgentProfile {
        id: "qwen-code",
        name: "Qwen Code",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.qwen/settings.json / .qwen/settings.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("qwen"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "aider",
        name: "Aider",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::ProxyWrap,
        config_hint: "monaa-guard wrap aider (loopback ANTHROPIC/OPENAI_BASE_URL)",
        auto_setup: false,
        offline_audit_logs: true,
        wrap_command: Some("aider"),
        wrap_supported: true,
        transport: "ephemeral-http-wrap",
    },
    AgentProfile {
        id: "amp",
        name: "Sourcegraph Amp",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.config/amp/settings.json / .amp/settings.json",
        auto_setup: true,
        offline_audit_logs: true,
        wrap_command: Some("amp"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "crush",
        name: "Charm Crush",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.config/crush/crush.json / .crush.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("crush"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "factory-droid",
        name: "Factory Droid",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.factory/mcp.json / .factory/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("droid"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "auggie",
        name: "Augment Auggie",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.augment/mcp.json / .augment/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("auggie"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "openhands",
        name: "OpenHands",
        category: "Autonomous Agent",
        integration_mode: IntegrationMode::ProxyWrap,
        config_hint: "monaa-guard wrap openhands (loopback LLM wire shield)",
        auto_setup: false,
        offline_audit_logs: false,
        wrap_command: Some("openhands"),
        wrap_supported: true,
        transport: "ephemeral-http-wrap",
    },
    AgentProfile {
        id: "plandex",
        name: "Plandex",
        category: "Autonomous Agent",
        integration_mode: IntegrationMode::ProxyWrap,
        config_hint: "monaa-guard wrap plandex (loopback LLM wire shield)",
        auto_setup: false,
        offline_audit_logs: false,
        wrap_command: Some("plandex"),
        wrap_supported: true,
        transport: "ephemeral-http-wrap",
    },
    AgentProfile {
        id: "claude-desktop",
        name: "Claude Desktop",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "claude_desktop_config.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "lm-studio",
        name: "LM Studio",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.lmstudio/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("lms"),
        wrap_supported: true,
        transport: "stdio",
    },
    AgentProfile {
        id: "cherry-studio",
        name: "Cherry Studio",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.cherry-studio/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "jan",
        name: "Jan AI",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/jan/mcp_config.json / ~/.config/jan/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "raycast",
        name: "Raycast AI",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/Library/Application Support/com.raycast.macos/mcp-config.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "librechat",
        name: "LibreChat",
        category: "Web / Self-Hosted",
        integration_mode: IntegrationMode::YamlExt,
        config_hint: "librechat.yaml (mcpServers:)",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio-yaml",
    },
    AgentProfile {
        id: "msty",
        name: "Msty Studio",
        category: "Desktop App",
        integration_mode: IntegrationMode::McpJson,
        config_hint: "~/.msty/mcp.json",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "stdio",
    },
    AgentProfile {
        id: "hermes-agent",
        name: "Hermes Agent",
        category: "Terminal CLI",
        integration_mode: IntegrationMode::YamlExt,
        config_hint: "~/.hermes/config.yaml (mcp_servers:)",
        auto_setup: true,
        offline_audit_logs: false,
        wrap_command: Some("hermes"),
        wrap_supported: true,
        transport: "stdio-yaml",
    },
    AgentProfile {
        id: "claude-web",
        name: "Claude Web / Mobile",
        category: "Web & Mobile",
        integration_mode: IntegrationMode::RemoteHttp,
        config_hint: "https://monaa.tech/mcp (Connectors -> Add custom connector)",
        auto_setup: false,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "streamable-http",
    },
    AgentProfile {
        id: "chatgpt-remote",
        name: "ChatGPT Developer MCP",
        category: "Web & Mobile",
        integration_mode: IntegrationMode::RemoteHttp,
        config_hint: "https://mcp.monaa.dev/mcp (Settings -> Connectors)",
        auto_setup: false,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "streamable-http",
    },
    AgentProfile {
        id: "mobile-mcp",
        name: "iOS / Android Shortcuts MCP",
        category: "Web & Mobile",
        integration_mode: IntegrationMode::RemoteHttp,
        config_hint: "https://monaa.dev/mcp (MCP 2026-07-28 Streamable HTTP)",
        auto_setup: false,
        offline_audit_logs: false,
        wrap_command: None,
        wrap_supported: false,
        transport: "streamable-http",
    },
];

/// Returns all verified AI agent profiles supported by `monaa-guard setup`, `audit`, and `wrap`.
pub fn all_agent_profiles() -> &'static [AgentProfile] {
    AGENT_PROFILES
}

/// Looks up a registered agent profile by slug ID or human display name (case-insensitive).
pub fn find_agent_profile(agent_or_id: &str) -> Option<&'static AgentProfile> {
    let trimmed = agent_or_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    AGENT_PROFILES
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed) || p.name.eq_ignore_ascii_case(trimmed))
}

/// Resolves the default executable for `monaa-guard wrap <agent>` when `-- <cmd...>` is omitted.
pub fn resolve_wrap_executable(agent_or_id: &str) -> String {
    if let Some(profile) = find_agent_profile(agent_or_id) {
        if let Some(cmd) = profile.wrap_command {
            return cmd.to_string();
        }
        return profile.id.to_string();
    }
    agent_or_id.trim().to_string()
}

/// Renders the full 32+ agent registry as pretty-printed JSON.
pub fn render_agents_registry_json() -> Result<String, GuardError> {
    let payload = AgentRegistryPayload {
        schema: "monaa-guard-agents-v1",
        count: AGENT_PROFILES.len(),
        agents: AGENT_PROFILES,
    };
    serde_json::to_string_pretty(&payload)
        .map_err(|e| GuardError::Config(format!("failed serializing agent registry JSON: {e}")))
}

/// Renders a concise terminal table listing every registered AI client and its wiring target.
pub fn render_agents_registry_table() -> String {
    let mut lines = Vec::with_capacity(AGENT_PROFILES.len() + 3);
    lines.push(format!(
        "monaa-guard // {} verified AI agent profiles (zero-key local & remote):",
        AGENT_PROFILES.len()
    ));
    for p in AGENT_PROFILES {
        let caps = match (p.auto_setup, p.wrap_supported, p.offline_audit_logs) {
            (true, true, true) => "setup,wrap,audit",
            (true, true, false) => "setup,wrap",
            (true, false, true) => "setup,audit",
            (true, false, false) => "setup",
            (false, true, true) => "wrap,audit",
            (false, true, false) => "wrap",
            (false, false, true) => "audit",
            (false, false, false) => "remote-http",
        };
        lines.push(format!(
            "  {:<16} {:<14} [{:<16}] {}",
            p.id,
            p.integration_mode.as_str(),
            caps,
            p.config_hint
        ));
    }
    lines.push("Run `monaa-guard setup --project` to merge detected IDEs/CLIs, or `monaa-guard wrap <agent>` for ephemeral loopback wire protection.".to_string());
    lines.join("\n")
}
