#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use monaa_guard::agents_registry::{render_agents_registry_json, render_agents_registry_table};
use monaa_guard::audit::{
    render_audit_share_card, render_audit_terminal, render_zero_arg_tty_summary, run_audit,
    write_audit_share_svg, AuditOptions,
};
use monaa_guard::audit_html::{render_audit_topology_html, write_audit_topology_html};
use monaa_guard::ci_gate::{render_ci_terminal, run_ci_gate, CiGateOptions};
use monaa_guard::cli::{
    render_proxy_startup_crest, run_savings_cli, stderr_colors_enabled, SavingsCliOptions,
};
use monaa_guard::cloud_shim::CloudGuardClient;
use monaa_guard::doctor::run_doctor_check;
use monaa_guard::hook::{run_post_tool_cli, run_pre_tool_cli};
use monaa_guard::init::{init_prototype_with_mode, OutputMode};
use monaa_guard::license::{
    delete_persisted_cert, load_persisted_cert, load_verified_local_cert_and_entitlement,
    resolve_cloud_base_url, resolve_local_cert_path, resolve_verifying_key_from_env,
    save_persisted_cert, save_persisted_cert_atomic, verify_ed25519_cert_in_ram,
    DEFAULT_PRO_MCP_URL,
};
use monaa_guard::mcp::{
    run_standalone_mcp_server_with_options, run_stdio_proxy_configured, ClientShimState,
    ProxyOptions,
};
use monaa_guard::memory_diet::{render_audit_fix_summary, run_audit_fix, AuditFixOptions};
use monaa_guard::now_epoch_ms;
use monaa_guard::policy::{GuardPolicy, LocalWireGuard};
use monaa_guard::setup::{
    inspect_setup_coverage, resolve_antigravity_mcp_configs, run_setup, SetupOptions,
};
use monaa_guard::skill_graph::{
    compile_skill_graph, render_compile_terminal, render_scan_terminal, scan_skill_graph,
    SkillGraphCompileOptions,
};
use monaa_guard::stats::resolve_shards_dir;
use monaa_guard::telemetry::{
    load_telemetry_state, maybe_sync_opt_in_telemetry, resolve_telemetry_state_path,
    save_telemetry_state_atomic,
};
use monaa_guard::wrap::{run_wrap, WrapOptions};

const DEFAULT_CERT_PATH: &str = ".monaa/license.json";

#[derive(Parser)]
#[command(
    name = "monaa-guard",
    version,
    about = "Apache-2.0 Prototype-Builder & Thin MCP 2026-07-28 Client Shim"
)]
struct Cli {
    /// Override wire-delta shard directory (default: ~/.monaa/shards)
    #[arg(long, global = true, value_name = "DIR")]
    shards_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum HookAction {
    /// Inspect PreToolUse stdin JSON via policy.rs (exit 2 on block, 0 on allow)
    #[command(name = "pre-tool")]
    PreTool {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Compact PostToolUse tool_response and attach _monaa_hint when enabled
    #[command(name = "post-tool")]
    PostTool,
}

#[derive(Subcommand)]
enum SkillGraphAction {
    /// Split monolithic CLAUDE.md/AGENTS.md (>120 lines) into a compact hub + .claude/.agents SKILL.md nodes
    Compile {
        /// Preview compiled SKILL.md DAG and compact hub without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Confirm saving .bak backup and replacing monolithic memory file with progressive hub
        #[arg(long)]
        yes: bool,
    },
    /// Scan 1..3-hop SKILL.md DAG edges and linked scripts for cycles and ToxicSkill payloads
    Scan {
        /// Exit non-zero when cycles or multi-hop ToxicSkill findings are detected
        #[arg(long)]
        fail_on_toxic: bool,
        /// Emit machine-readable JSON scan report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Generate SPEC.md, TASKS.md, SKILL.md, CLAUDE.md, .mcp.json, .claude/settings.json, and monaa-guard.toml for a prototype idea
    Init {
        idea: String,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputMode::Terse)]
        output_mode: OutputMode,
    },
    /// Thin MCP 2026-07-28 stdio wrapper (wire checks + metadata-only cloud Pro forwarding)
    Proxy {
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long, default_value = "monaa-guard.toml")]
        config: PathBuf,
        /// Spool pre-compaction payloads into volatile RAM and expose monaa_recover_lines (also MONAA_RECOVERABLE=1)
        #[arg(long)]
        recoverable: bool,
        /// Allow legitimate post-handshake tools/list schema changes and list_changed notices (also MONAA_ALLOW_SCHEMA_DRIFT=1)
        #[arg(long)]
        allow_schema_drift: bool,
        /// Direct upstream command and arguments after `--` (used by wrapped agent configs)
        #[arg(last = true, value_name = "UPSTREAM_ARGV")]
        upstream_argv: Vec<String>,
    },
    /// Activate, inspect, or remove a local MONAA Pro / 7-Day Trial / Enterprise key
    Activate {
        /// Signed Ed25519 MONAA license key
        #[arg(long)]
        key: Option<String>,
        /// Show currently activated local tier and expiry without modifying disk
        #[arg(long)]
        status: bool,
        /// Remove ~/.monaa/license.json and revert to Free Open Source tier
        #[arg(long)]
        deactivate: bool,
        /// Optional positional legacy key argument
        cert: Option<String>,
    },
    /// Print borderless M-crest wire-delta telemetry & WORM SHA-256 receipts
    #[command(visible_alias = "stats")]
    Savings {
        /// Verify every per-PID shard SHA-256 receipt (exits 2 on tampering)
        #[arg(long)]
        verify: bool,
        /// Emit machine-readable JSON rollup instead of ANSI report
        #[arg(long)]
        json: bool,
        /// Show per-server / per-PID shard breakdown
        #[arg(long)]
        shards: bool,
        /// Reset shards directory and write a fresh sealed zero baseline shard
        #[arg(long)]
        reset: bool,
        /// Emit a crisp side-by-side terminal Score + scannable QR share card
        #[arg(long)]
        share: bool,
        /// Export a 1200x630 editorial vector SVG card with Score, QR, and copy prompt
        #[arg(long, value_name = "PATH")]
        share_svg: Option<PathBuf>,
    },
    /// Offline retro-audit of local Claude/Codex/Cursor/Cline/Roo/Aider session logs (`0` network calls)
    Audit {
        /// Lookback window for modified local session logs (e.g. `30d`, `7d`, `24h`, `all`)
        #[arg(long, default_value = "30d")]
        since: String,
        /// Emit machine-readable JSON summary
        #[arg(long)]
        json: bool,
        /// Emit a crisp side-by-side terminal Score + scannable QR share card
        #[arg(long)]
        share: bool,
        /// Export a 1200x630 editorial vector SVG card with Score, QR, and copy prompt
        #[arg(long, value_name = "PATH")]
        share_svg: Option<PathBuf>,
        /// Export a self-contained offline interactive HTML & SVG topology report (`0` CDNs)
        #[arg(long, value_name = "PATH")]
        html: Option<PathBuf>,
        /// AST-protected memory-file diet trimming filler while protecting code & negations
        #[arg(long)]
        fix: bool,
        /// Preview proposed memory-file diet without touching disk
        #[arg(long)]
        dry_run: bool,
        /// Confirm atomic rewrite and .bak backup creation for `audit --fix`
        #[arg(long)]
        yes: bool,
    },
    /// Issue & save a free 7-day cloud trial cert (7 days from first cloud hit + Day-1 MONAA Native Model priority)
    Trial {
        email: String,
        #[arg(long)]
        github: String,
    },
    /// Report wire-check latency (us) and BYOK key-custody audit
    Doctor,
    /// Run standalone MCP 2026-07-28 stdio firewall and local payload compactor server
    Mcp {
        /// Omit outputSchema, keep minimal safety/egress annotations, and trim descriptions (`<= 4.5 KB`); also settable via MONAA_COMPACT_SCHEMA=1
        #[arg(long)]
        compact_schema: bool,
    },
    /// Intercept Claude Code / Cursor PreToolUse & PostToolUse stdin JSON hooks
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Auto-wrap installed local AI agent MCP stdio configs (or undo cleanly)
    Setup {
        /// List all 32+ supported AI agent profiles and integration modes
        #[arg(long)]
        list_agents: bool,
        /// Emit machine-readable JSON when combined with --list-agents
        #[arg(long)]
        json: bool,
        /// Explicitly inspect home/global agent configs only
        #[arg(long)]
        global: bool,
        /// Preview changes without modifying any config files or creating backups
        #[arg(long)]
        dry_run: bool,
        /// Restore original configs from .monaa-guard.bak (or unwrap in-place if edited)
        #[arg(long)]
        undo: bool,
        /// Wrap servers with --recoverable enabled (volatile RAM payload recovery)
        #[arg(long)]
        recoverable: bool,
        /// On --undo, force verbatim restore from .monaa-guard.bak even if post-setup edits exist
        #[arg(long)]
        force: bool,
        /// Also inspect project-local ./.mcp.json and project IDE configs alongside user home configs
        #[arg(long)]
        project: bool,
        /// Proxy-wrap matching 3rd-party MCP server(s) (`<name>` or `all`) & protect `.claudeignore`
        #[arg(long, value_name = "SERVER_OR_ALL")]
        seatbelt: Option<String>,
        /// Override home directory (used for isolated testing; defaults to $HOME)
        #[arg(long, hide = true)]
        home_dir: Option<PathBuf>,
    },
    /// Compile monolithic CLAUDE.md into progressive SKILL.md DAGs and scan for cycles / ToxicSkill hops
    #[command(name = "skill-graph")]
    SkillGraph {
        #[command(subcommand)]
        action: SkillGraphAction,
    },
    /// Wrap any non-MCP CLI agent with an ephemeral loopback HTTP wire shield & compactor
    Wrap {
        /// Agent profile slug or executable name (e.g. `aider`, `openhands`, `plandex`, `codex`)
        agent: String,
        /// Override upstream Anthropic base URL (defaults to ANTHROPIC_BASE_URL or https://api.anthropic.com)
        #[arg(long)]
        anthropic_upstream: Option<String>,
        /// Override upstream OpenAI base URL (defaults to OPENAI_BASE_URL or https://api.openai.com/v1)
        #[arg(long)]
        openai_upstream: Option<String>,
        /// Explicit command & arguments to run after `--` (defaults to `<agent>`)
        #[arg(last = true, value_name = "CMD_ARGV")]
        cmd_argv: Vec<String>,
    },
    /// Audit project memory bloat & MCP secret exposures for CI Effective Token governance
    Ci {
        /// Maximum Effective Tokens (`ET = m * (1.0*I + 0.1*C + 4.0*O)`) allowed
        #[arg(long, default_value_t = 25_000)]
        max_effective_tokens: u64,
        /// Model billing multiplier tier (`haiku`, `sonnet`, `opus`)
        #[arg(long, default_value = "sonnet")]
        model_tier: String,
        /// Fail non-zero on detected secret or unsafe wire exposures
        #[arg(long)]
        fail_on_exposure: bool,
        /// Emit machine-readable JSON summary
        #[arg(long)]
        json: bool,
    },
    /// Manage anonymous integer-only CLI savings telemetry (strict default: OFF)
    Telemetry {
        /// Opt in to anonymous integer-only cumulative savings sync (`POST /v1/telemetry`)
        #[arg(long)]
        opt_in: bool,
        /// Opt out and stop all telemetry syncs (0 network calls)
        #[arg(long)]
        opt_out: bool,
        /// Print current telemetry opt-in status JSON locally (0 network calls)
        #[arg(long)]
        status: bool,
        /// Attempt an immediate non-blocking sync when opted in
        #[arg(long)]
        sync: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args_os().len() <= 1 {
        if !std::io::stdin().is_terminal() {
            if let Err(e) = run_standalone_mcp_server_with_options(false).await {
                eprintln!("mcp server exited with error: {e}");
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        return run_zero_arg_tty_hook();
    }

    let cli = Cli::parse();
    let cloud_base = resolve_cloud_base_url();

    let Some(command) = cli.command else {
        return run_zero_arg_tty_hook();
    };

    match command {
        Commands::Init {
            idea,
            dir,
            output_mode,
        } => match init_prototype_with_mode(&idea, &dir, output_mode) {
            Ok(report) => {
                println!(
                    "Initialized prototype scaffold in {} ({} files)",
                    report.root.display(),
                    report.generated_files.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("init failed: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Proxy {
            upstream,
            config,
            recoverable,
            allow_schema_drift,
            upstream_argv,
        } => {
            let trimmed_upstream = upstream
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if trimmed_upstream.is_some() && !upstream_argv.is_empty() {
                eprintln!(
                    "proxy accepts either --upstream <CMD> or -- <COMMAND> [ARGS...], not both"
                );
                return ExitCode::FAILURE;
            }
            let display_upstream = match trimmed_upstream {
                Some(ref cmd) => cmd.clone(),
                None if !upstream_argv.is_empty() => upstream_argv.join(" "),
                None => {
                    eprintln!("proxy requires --upstream <CMD> or -- <COMMAND> [ARGS...]");
                    return ExitCode::FAILURE;
                }
            };
            let policy = match GuardPolicy::load_or_default(&config) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("policy load failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let cert_opt = load_persisted_cert(&PathBuf::from(DEFAULT_CERT_PATH));
            let cloud = match cert_opt {
                Some(c) => CloudGuardClient::new(cloud_base.clone(), c.to_string()).ok(),
                None => None,
            };
            let now_ms = now_epoch_ms();
            let state = ClientShimState {
                session_id: format!("sess_{now_ms}"),
                wire_guard: LocalWireGuard::new(policy, now_ms),
                cloud,
                msg_counter: 0,
                pending_notifications: Vec::new(),
                savings_path_override: None,
            };
            eprintln!(
                "{}",
                render_proxy_startup_crest(&display_upstream, stderr_colors_enabled())
            );
            let opts = ProxyOptions {
                shards_dir_override: cli.shards_dir,
                recoverable,
                allow_schema_drift,
                upstream_argv,
            };
            if let Err(e) = run_stdio_proxy_configured(&display_upstream, state, opts).await {
                eprintln!("proxy exited with error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::Activate {
            key,
            status,
            deactivate,
            cert,
        } => {
            let cert_path = resolve_local_cert_path();
            if deactivate {
                match delete_persisted_cert(&cert_path) {
                    Ok(true) => println!(
                        "Removed {}. Reverted to Free Open Source tier (100% local Apache-2.0 compaction + Wire-Shield).",
                        cert_path.display()
                    ),
                    Ok(false) => {
                        println!("No local license file found at {}. Already on Free Open Source tier.", cert_path.display());
                    }
                    Err(e) => {
                        eprintln!("deactivate failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                return ExitCode::SUCCESS;
            }
            if status {
                let now_ms = now_epoch_ms();
                match load_verified_local_cert_and_entitlement(now_ms) {
                    Some((_tok, ent)) => {
                        println!("Status         : ACTIVE");
                        println!(
                            "Tier           : {} ({})",
                            ent.tier_display_label(),
                            ent.raw_tier
                        );
                        println!("Days remaining : {}", ent.days_remaining(now_ms));
                        println!("License file   : {}", cert_path.display());
                    }
                    None => {
                        println!("Status         : FREE OPEN SOURCE (no valid active Pro key)");
                        println!("License file   : {}", cert_path.display());
                        println!("Upgrade / Trial: https://monaa.tech/guard -> monaa-guard activate --key <KEY>");
                    }
                }
                return ExitCode::SUCCESS;
            }

            let raw_key_opt = key
                .or(cert)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let raw_key = match raw_key_opt {
                Some(k) => k,
                None if std::io::stdin().is_terminal() => {
                    print!("? Paste your MONAA Pro or 7-Day Trial Key: ");
                    let _ = std::io::stdout().flush();
                    let mut buf = String::new();
                    if let Err(e) = std::io::stdin().read_line(&mut buf) {
                        eprintln!("failed reading key input: {e}");
                        return ExitCode::FAILURE;
                    }
                    let trimmed = buf.trim().to_string();
                    if trimmed.is_empty() {
                        eprintln!("No key entered. Usage: monaa-guard activate --key <KEY>");
                        return ExitCode::FAILURE;
                    }
                    trimmed
                }
                None => {
                    let mut buf = String::new();
                    let _ = std::io::stdin().read_to_string(&mut buf);
                    let trimmed = buf.trim().to_string();
                    if trimmed.is_empty() {
                        println!(
                            "Usage: monaa-guard activate [--key <KEY>] [--status] [--deactivate]"
                        );
                        return ExitCode::SUCCESS;
                    }
                    trimmed
                }
            };

            let Some(verifying_key) = resolve_verifying_key_from_env() else {
                eprintln!(
                    "activate failed: MONAA_LICENSE_PUBKEY_HEX is unset or invalid (fail-closed)."
                );
                return ExitCode::FAILURE;
            };
            let now_ms = now_epoch_ms();
            let ent = match verify_ed25519_cert_in_ram(&verifying_key, &raw_key, now_ms) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("activate failed: {e} (existing disk state untouched).");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = save_persisted_cert_atomic(&cert_path, &raw_key, now_ms) {
                eprintln!("activate failed saving {}: {e}", cert_path.display());
                return ExitCode::FAILURE;
            }
            println!("Activated {} ({})", ent.tier_display_label(), ent.raw_tier);
            println!("Days remaining : {}", ent.days_remaining(now_ms));
            println!("Saved to       : {} (mode 0600)", cert_path.display());
            println!("Local agents   : All 36 local agent configs work automatically — zero .mcp.json edits needed.");
            if ent.is_enterprise_airgapped() {
                println!("Air-gap binary : Place stripped binary at ~/.monaa/bin/monaa-guard-pro (0 network calls).");
            } else {
                println!("Remote MCP URL : {DEFAULT_PRO_MCP_URL}?key={raw_key}");
            }
            ExitCode::SUCCESS
        }
        Commands::Savings {
            verify,
            json,
            shards,
            reset,
            share,
            share_svg,
        } => {
            let shards_dir = resolve_shards_dir(cli.shards_dir.as_deref());
            let code = run_savings_cli(
                &shards_dir,
                SavingsCliOptions {
                    verify,
                    json,
                    shards,
                    reset,
                    share,
                    share_svg,
                },
            );
            if code == ExitCode::SUCCESS && !reset {
                let state_path = resolve_telemetry_state_path(cli.shards_dir.as_deref());
                let _ = maybe_sync_opt_in_telemetry(&shards_dir, &state_path).await;
            }
            code
        }
        Commands::Audit {
            since,
            json,
            share,
            share_svg,
            html,
            fix,
            dry_run,
            yes,
        } => {
            if fix {
                match run_audit_fix(&AuditFixOptions {
                    dry_run,
                    yes,
                    project_dir: None,
                }) {
                    Ok(results) => {
                        println!("{}", render_audit_fix_summary(&results, dry_run));
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("audit --fix failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let opts = AuditOptions {
                since,
                ..Default::default()
            };
            match run_audit(&opts) {
                Ok(report) => {
                    if let Some(ref svg_path) = share_svg {
                        if let Err(e) = write_audit_share_svg(svg_path, &report) {
                            eprintln!("audit share SVG write failed: {e}");
                            return ExitCode::FAILURE;
                        }
                        if !json && !share {
                            println!(
                                "Exported custom QR share card SVG (1200x630 -> {})",
                                svg_path.display()
                            );
                        }
                    }
                    if let Some(ref html_path) = html {
                        let proj_dir = std::env::current_dir().ok();
                        let scan = match scan_skill_graph(proj_dir.as_deref()) {
                            Ok(s) => s,
                            Err(e) => {
                                eprintln!("audit --html skill-graph scan failed: {e}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let home_dir = std::env::var_os("HOME")
                            .or_else(|| std::env::var_os("USERPROFILE"))
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("."));
                        let cov = inspect_setup_coverage(&home_dir, proj_dir.as_deref());
                        let rendered = render_audit_topology_html(&report, &scan, &cov);
                        if let Err(e) = write_audit_topology_html(html_path, &rendered) {
                            eprintln!("audit --html write failed: {e}");
                            return ExitCode::FAILURE;
                        }
                        if !json && !share {
                            println!(
                                "Exported offline wire & SKILL.md topology HTML -> {}",
                                html_path.display()
                            );
                        }
                    }
                    if json {
                        match serde_json::to_string_pretty(&report) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!("audit JSON serialization failed: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else if share {
                        println!("{}", render_audit_share_card(&report));
                    } else if share_svg.is_none() && html.is_none() {
                        println!("{}", render_audit_terminal(&report));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("audit failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Trial { email, github } => {
            match CloudGuardClient::request_cloud_trial(&cloud_base, &email, &github).await {
                Ok(resp) => {
                    if let Err(e) = save_persisted_cert(
                        &PathBuf::from(DEFAULT_CERT_PATH),
                        &resp.certificate,
                        now_epoch_ms(),
                    ) {
                        eprintln!("failed saving trial cert to {DEFAULT_CERT_PATH}: {e}");
                        return ExitCode::FAILURE;
                    }
                    println!(
                        "7-day cloud M-PrefixLock trial cert saved to {DEFAULT_CERT_PATH}.\n\
                         Clock starts on your first cloud call (7 full days = {} ms).\n\
                         Includes: M-PrefixLock Cloud KV-Prefix alignment + -32021 schema pinning + M-ReceiptWORM + $5,000 multi-asset cap + Day-1 Priority on Coming Soon MONAA Native AI Model.\n\
                         After Day 7: smoothly keeps 100% unlimited free local compactor + upgrade at India ₹9 No-AutoPay -> ₹999/30d / Global $3.90 Month 1 -> $25/mo.",
                        resp.trial_duration_ms
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("trial issuance failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Doctor => {
            let cert_opt = load_persisted_cert(&PathBuf::from(DEFAULT_CERT_PATH));
            let summary = if cert_opt.is_some() {
                format!("MONAA_LICENSE_CERT configured -> M-PrefixLock Cloud KV-Prefix alignment + unlimited local compactor at {cloud_base}/v1/guard/*")
            } else {
                "100% unlimited free local token compactor + fail-closed wire shield (8-12 us p50 / 23-37 us p99 in-process; 0 signup friction). Run `monaa-guard trial <email> --github <id>` for 7-day cloud M-PrefixLock + Day-1 MONAA Native Model priority.".to_string()
            };
            let report = run_doctor_check(1_000, cloud_base, summary);
            let detected_ag_configs: Vec<String> = resolve_antigravity_mcp_configs()
                .into_iter()
                .filter(|p| p.is_file())
                .map(|p| p.display().to_string())
                .collect();
            let json_result = serde_json::to_value(&report).and_then(|mut val| {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "antigravity_mcp_configs".to_string(),
                        serde_json::json!(detected_ag_configs),
                    );
                }
                serde_json::to_string_pretty(&val)
            });
            match json_result {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("doctor serialization failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Mcp { compact_schema } => {
            if let Err(e) = run_standalone_mcp_server_with_options(compact_schema).await {
                eprintln!("mcp server exited with error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::Hook { action } => match action {
            HookAction::PreTool { config } => run_pre_tool_cli(config.as_deref()),
            HookAction::PostTool => run_post_tool_cli(),
        },
        Commands::Setup {
            list_agents,
            json,
            global,
            dry_run,
            undo,
            recoverable,
            force,
            project,
            seatbelt,
            home_dir,
        } => {
            if list_agents {
                if json {
                    match render_agents_registry_json() {
                        Ok(out) => {
                            println!("{out}");
                            return ExitCode::SUCCESS;
                        }
                        Err(e) => {
                            eprintln!("setup --list-agents --json failed: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                println!("{}", render_agents_registry_table());
                return ExitCode::SUCCESS;
            }
            let opts = SetupOptions {
                dry_run,
                undo,
                recoverable,
                force,
                project,
                global,
                home_dir,
                seatbelt,
                ..Default::default()
            };
            match run_setup(&opts) {
                Ok(report) => {
                    println!("{}", report.render_summary());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("setup failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::SkillGraph { action } => match action {
            SkillGraphAction::Compile { dry_run, yes } => {
                match compile_skill_graph(&SkillGraphCompileOptions {
                    dry_run,
                    yes,
                    project_dir: None,
                }) {
                    Ok(report) => {
                        println!("{}", render_compile_terminal(&report));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("skill-graph compile failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            SkillGraphAction::Scan {
                fail_on_toxic,
                json,
            } => match scan_skill_graph(None) {
                Ok(report) => {
                    if json {
                        match serde_json::to_string_pretty(&report) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!("skill-graph JSON serialization failed: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!("{}", render_scan_terminal(&report));
                    }
                    if fail_on_toxic && !report.pass {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("skill-graph scan failed: {e}");
                    ExitCode::FAILURE
                }
            },
        },
        Commands::Wrap {
            agent,
            anthropic_upstream,
            openai_upstream,
            cmd_argv,
        } => {
            run_wrap(WrapOptions {
                agent,
                cmd_argv,
                anthropic_upstream,
                openai_upstream,
            })
            .await
        }
        Commands::Ci {
            max_effective_tokens,
            model_tier,
            fail_on_exposure,
            json,
        } => {
            match run_ci_gate(&CiGateOptions {
                max_effective_tokens,
                model_tier,
                fail_on_exposure,
                project_dir: None,
            }) {
                Ok(report) => {
                    if json {
                        for ann in &report.annotations {
                            eprintln!(
                                "::{} file={},line={}::{}",
                                ann.level, ann.file, ann.line, ann.message
                            );
                        }
                        match serde_json::to_string_pretty(&report) {
                            Ok(out) => println!("{out}"),
                            Err(e) => {
                                eprintln!("ci JSON serialization failed: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else {
                        println!("{}", render_ci_terminal(&report));
                    }
                    if report.pass {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("ci failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Telemetry {
            opt_in,
            opt_out,
            status,
            sync,
        } => {
            if opt_in && opt_out {
                eprintln!("telemetry accepts either --opt-in or --opt-out, not both");
                return ExitCode::FAILURE;
            }
            let shards_dir = resolve_shards_dir(cli.shards_dir.as_deref());
            let state_path = resolve_telemetry_state_path(cli.shards_dir.as_deref());
            let mut state = load_telemetry_state(&state_path);
            if opt_in {
                state.telemetry_opt_in = true;
                if let Err(e) = save_telemetry_state_atomic(&state_path, &state) {
                    eprintln!("failed saving telemetry opt-in state: {e}");
                    return ExitCode::FAILURE;
                }
            } else if opt_out {
                state.telemetry_opt_in = false;
                if let Err(e) = save_telemetry_state_atomic(&state_path, &state) {
                    eprintln!("failed saving telemetry opt-out state: {e}");
                    return ExitCode::FAILURE;
                }
            }
            let synced_now = if sync && state.telemetry_opt_in {
                let ok = maybe_sync_opt_in_telemetry(&shards_dir, &state_path).await;
                state = load_telemetry_state(&state_path);
                ok
            } else {
                false
            };
            if status || opt_in || opt_out || (!opt_in && !opt_out && !sync) || sync {
                let out = serde_json::json!({
                    "telemetry_opt_in": state.telemetry_opt_in,
                    "state_path": state_path.display().to_string(),
                    "last_synced_tokens_saved": state.last_synced_tokens_saved,
                    "last_synced_responses": state.last_synced_responses,
                    "last_synced_at_ms": state.last_synced_at_ms,
                    "synced_now": synced_now,
                    "payload_fields": ["tokens_saved_delta", "compactions_delta", "version"],
                    "zero_paths_zero_prompts_zero_keys": true,
                });
                match serde_json::to_string_pretty(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("telemetry status serialization error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            ExitCode::SUCCESS
        }
    }
}

fn run_zero_arg_tty_hook() -> ExitCode {
    match run_audit(&AuditOptions::quick_hook()) {
        Ok(report) => {
            println!("{}", render_zero_arg_tty_summary(&report));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("monaa-guard quick audit warning: {e}");
            ExitCode::SUCCESS
        }
    }
}
