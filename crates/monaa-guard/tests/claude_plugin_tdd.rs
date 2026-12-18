#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn repo_root() -> DynResult<PathBuf> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .ok_or_else(|| "missing workspace root".into())
}

fn read_json(path: &std::path::Path) -> DynResult<Value> {
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

#[test]
fn claude_plugin_manifests_skills_and_unscoped_npm_workspace_conform_to_schema() -> DynResult<()> {
    let root = repo_root()?;
    let expected_ver = env!("CARGO_PKG_VERSION");

    // 1. .claude-plugin/plugin.json (must strictly omit `engines`)
    let plugin_json = read_json(&root.join(".claude-plugin/plugin.json"))?;
    assert_eq!(plugin_json["name"], "monaa-guard");
    assert_eq!(plugin_json["displayName"], "MONAA-Guard");
    assert_eq!(plugin_json["version"], expected_ver);
    assert_eq!(plugin_json["license"], "Apache-2.0");
    assert_eq!(plugin_json["defaultEnabled"], true);
    assert!(
        plugin_json.get("engines").is_none(),
        "plugin.json must strictly omit `engines` for Claude Code v2.0.15..v2.1.x compatibility"
    );

    // 2. .claude-plugin/marketplace.json (must strictly omit `engines`)
    let market_json = read_json(&root.join(".claude-plugin/marketplace.json"))?;
    assert_eq!(market_json["name"], "monaa-research");
    assert!(
        market_json.get("engines").is_none(),
        "marketplace.json must strictly omit `engines`"
    );
    assert_eq!(market_json["metadata"]["version"], expected_ver);
    let plugins = market_json["plugins"]
        .as_array()
        .ok_or("marketplace.json missing plugins array")?;
    assert_eq!(plugins.len(), 1);
    let entry = &plugins[0];
    assert_eq!(entry["name"], "monaa-guard");
    assert_eq!(entry["displayName"], "MONAA-Guard");
    assert_eq!(entry["version"], expected_ver);
    assert_eq!(entry["source"], "./");
    assert_eq!(entry["defaultEnabled"], true);
    assert!(
        entry.get("engines").is_none(),
        "marketplace plugin entry must strictly omit `engines`"
    );

    // 3. Root plugin .mcp.json
    let mcp_json = read_json(&root.join(".mcp.json"))?;
    let server = mcp_json
        .pointer("/mcpServers/monaa-guard")
        .ok_or(".mcp.json missing mcpServers.monaa-guard")?;
    let valid_stdio_npx = server.get("command").and_then(Value::as_str) == Some("npx")
        && server
            .get("args")
            .and_then(Value::as_array)
            .is_some_and(|a| {
                a.iter().filter_map(Value::as_str).collect::<Vec<_>>()
                    == ["-y", "monaa-guard", "mcp"]
            });
    let valid_http = server
        .get("url")
        .and_then(Value::as_str)
        .is_some_and(|u| u.starts_with("https://monaa.dev"));
    assert!(
        valid_stdio_npx || valid_http,
        "plugin .mcp.json must wire npx -y monaa-guard mcp or https://monaa.dev: {server}"
    );

    // 4. Native plugin skills (/monaa-guard:savings and /monaa-guard:doctor)
    for (skill_name, expected_cmd) in [
        ("savings", "monaa-guard savings"),
        ("doctor", "monaa-guard doctor"),
    ] {
        let skill_md = fs::read_to_string(root.join(format!("skills/{skill_name}/SKILL.md")))?;
        assert!(skill_md.starts_with("---\n"));
        assert!(skill_md.contains(&format!("name: {skill_name}\n")));
        assert!(skill_md.contains("description: "));
        assert!(skill_md.contains(expected_cmd));
    }

    // 5. Zero-postinstall npm workspace (unscoped root + Unix binaries, user-scoped Windows package)
    let wrapper_pkg = read_json(&root.join("npm/monaa-guard/package.json"))?;
    assert_eq!(wrapper_pkg["name"], "monaa-guard");
    assert!(
        !wrapper_pkg["name"]
            .as_str()
            .is_some_and(|n| n.starts_with('@')),
        "root npm wrapper must remain unscoped (`monaa-guard`)"
    );
    assert_eq!(wrapper_pkg["version"], expected_ver);
    assert_eq!(wrapper_pkg["type"], "module");
    assert_eq!(wrapper_pkg["license"], "Apache-2.0");
    assert_eq!(wrapper_pkg["bin"]["monaa-guard"], "./bin/monaa-guard.js");
    assert!(
        wrapper_pkg.get("scripts").is_none(),
        "wrapper package.json must have zero scripts/postinstall"
    );

    let platforms = [
        ("monaa-guard-darwin-arm64", "darwin", "arm64", false),
        ("monaa-guard-darwin-x64", "darwin", "x64", false),
        ("monaa-guard-linux-x64-musl", "linux", "x64", false),
        ("monaa-guard-linux-arm64-gnu", "linux", "arm64", false),
        ("@monaaresearch/guard-windows-x64", "win32", "x64", true),
    ];
    let opt_deps = wrapper_pkg["optionalDependencies"]
        .as_object()
        .ok_or("npm wrapper missing optionalDependencies")?;
    assert_eq!(opt_deps.len(), platforms.len());

    for (pkg_name, expected_os, expected_cpu, expect_scoped) in platforms {
        if expect_scoped {
            assert!(
                pkg_name.starts_with("@monaaresearch/"),
                "Windows npm package must use @monaaresearch scope: {pkg_name}"
            );
        } else {
            assert!(
                !pkg_name.starts_with('@'),
                "Unix npm package must be unscoped: {pkg_name}"
            );
        }
        assert_eq!(
            opt_deps.get(pkg_name).and_then(Value::as_str),
            Some(expected_ver)
        );
        let dir_name = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
        let plat_pkg = read_json(&root.join(format!("npm/platforms/{dir_name}/package.json")))?;
        assert_eq!(plat_pkg["name"], pkg_name);
        assert_eq!(plat_pkg["version"], expected_ver);
        assert_eq!(plat_pkg["preferUnplugged"], true);
        if expect_scoped {
            assert_eq!(plat_pkg["publishConfig"]["access"], "public");
        }
        assert!(
            plat_pkg.get("scripts").is_none(),
            "{pkg_name} must have zero scripts/postinstall"
        );
        assert_eq!(
            plat_pkg["os"].as_array().map(|a| a.as_slice()),
            Some(&[Value::String(expected_os.to_string())][..])
        );
        assert_eq!(
            plat_pkg["cpu"].as_array().map(|a| a.as_slice()),
            Some(&[Value::String(expected_cpu.to_string())][..])
        );
    }

    let bin_js = fs::read_to_string(root.join("npm/monaa-guard/bin/monaa-guard.js"))?;
    assert!(bin_js.starts_with("#!/usr/bin/env node\n"));
    assert!(bin_js.contains("createRequire(import.meta.url)"));
    assert!(bin_js.contains(".resolve("));
    assert!(bin_js.contains("@monaaresearch/guard-windows-x64"));
    assert!(bin_js.contains("bin/monaa-guard.exe"));
    assert!(bin_js.contains("spawnSync("));
    assert!(bin_js.contains("!process.stdin.isTTY"));
    assert!(bin_js.contains("'mcp'"));
    assert!(bin_js.contains("cargo install monaa-guard"));
    assert!(bin_js.contains("https://monaa.dev/mcp"));

    // 6. Registry manifest version sync
    let server_json = read_json(&root.join("server.json"))?;
    assert_eq!(server_json["version"], expected_ver);
    let srv_pkgs = server_json["packages"]
        .as_array()
        .ok_or("server.json missing packages")?;
    assert_eq!(srv_pkgs.len(), 6);
    assert_eq!(srv_pkgs[0]["registryType"], "npm");
    assert_eq!(srv_pkgs[0]["identifier"], "monaa-guard");
    assert_eq!(srv_pkgs[0]["version"], expected_ver);
    assert!(
        srv_pkgs[0].get("registryBaseUrl").is_none(),
        "server.json packages[0] must omit invalid registryBaseUrl"
    );
    assert_eq!(
        wrapper_pkg.get("mcpName").and_then(Value::as_str),
        server_json.get("name").and_then(Value::as_str),
        "npm wrapper mcpName must match server.json name for Official MCP Registry verification"
    );
    assert_eq!(
        wrapper_pkg["mcpName"],
        "io.github.monaa-research/monaa-guard"
    );
    let glama_json = read_json(&root.join("glama.json"))?;
    assert_eq!(glama_json["version"], expected_ver);

    Ok(())
}

struct TempFixtureDir(PathBuf);

impl Drop for TempFixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> DynResult<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

#[test]
fn bump_version_check_passes_and_dry_run_roundtrip_is_atomic() -> DynResult<()> {
    if cfg!(windows) {
        return Ok(());
    }

    let root = repo_root()?;
    let script = root.join("scripts/bump_version.sh");
    assert!(script.is_file(), "missing scripts/bump_version.sh");

    let live_check = Command::new("bash")
        .arg(&script)
        .arg("--check")
        .current_dir(&root)
        .output()?;
    assert!(
        live_check.status.success(),
        "bump_version.sh --check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live_check.stdout),
        String::from_utf8_lossy(&live_check.stderr)
    );

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let fixture_root =
        std::env::temp_dir().join(format!("monaa-bump-tdd-{}-{nonce}", std::process::id()));
    let _guard = TempFixtureDir(fixture_root.clone());

    let manifests = [
        "Cargo.toml",
        "Cargo.lock",
        "server.json",
        "glama.json",
        "install.sh",
        "install.ps1",
        "SECURITY.md",
        "AGENTS.md",
        "CLAUDE.md",
        "README.md",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".github/workflows/release.yml",
        "npm/monaa-guard/package.json",
        "npm/platforms/monaa-guard-darwin-arm64/package.json",
        "npm/platforms/monaa-guard-darwin-x64/package.json",
        "npm/platforms/monaa-guard-linux-x64-musl/package.json",
        "npm/platforms/monaa-guard-linux-arm64-gnu/package.json",
        "npm/platforms/guard-windows-x64/package.json",
        "crates/monaa-guard/Cargo.toml",
        ".mcp.json",
        "scripts/bump_version.sh",
    ];

    let mut originals = Vec::with_capacity(manifests.len());
    for rel in manifests {
        let src = root.join(rel);
        let dst = fixture_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
        originals.push((rel, fs::read(&src)?));
    }
    copy_dir_recursive(
        &root.join("crates/monaa-guard/src"),
        &fixture_root.join("crates/monaa-guard/src"),
    )?;
    if root.join("crates/monaa-guard-wasm/Cargo.toml").is_file() {
        let wasm_dst = fixture_root.join("crates/monaa-guard-wasm");
        fs::create_dir_all(&wasm_dst)?;
        fs::copy(
            root.join("crates/monaa-guard-wasm/Cargo.toml"),
            wasm_dst.join("Cargo.toml"),
        )?;
        copy_dir_recursive(
            &root.join("crates/monaa-guard-wasm/src"),
            &wasm_dst.join("src"),
        )?;
    }
    copy_dir_recursive(&root.join("skills"), &fixture_root.join("skills"))?;

    let orig_ver = env!("CARGO_PKG_VERSION");
    let orig_srv = read_json(&fixture_root.join("server.json"))?;
    let orig_shas: Vec<String> = orig_srv["packages"]
        .as_array()
        .ok_or("server.json missing packages")?
        .iter()
        .filter_map(|p| {
            p.get("fileSha256")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert_eq!(orig_shas.len(), 5);

    let fixture_script = fixture_root.join("scripts/bump_version.sh");
    let bump_up = Command::new("bash")
        .arg(&fixture_script)
        .arg("--skip-claude")
        .arg("0.2.7")
        .current_dir(&fixture_root)
        .output()?;
    assert!(
        bump_up.status.success(),
        "bump to 0.2.7 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bump_up.stdout),
        String::from_utf8_lossy(&bump_up.stderr)
    );

    let srv_27 = read_json(&fixture_root.join("server.json"))?;
    assert_eq!(srv_27["version"], "0.2.7");
    let pkgs_27 = srv_27["packages"]
        .as_array()
        .ok_or("server.json 0.2.7 missing packages")?;
    assert_eq!(pkgs_27.len(), orig_shas.len() + 1);
    let mut mcpb_idx = 0usize;
    let mut npm_count = 0usize;
    for pkg in pkgs_27 {
        assert_eq!(pkg["version"], "0.2.7");
        if pkg.get("registryType").and_then(Value::as_str) == Some("npm") {
            npm_count += 1;
            assert_eq!(pkg["identifier"], "monaa-guard");
            continue;
        }
        let ident = pkg["identifier"].as_str().ok_or("missing identifier")?;
        assert!(ident.contains("/releases/download/v0.2.7/monaa-guard-v0.2.7-"));
        assert_eq!(
            pkg["fileSha256"].as_str(),
            Some(orig_shas[mcpb_idx].as_str())
        );
        mcpb_idx += 1;
    }
    assert_eq!(npm_count, 1);
    assert_eq!(mcpb_idx, orig_shas.len());

    let npm_27 = read_json(&fixture_root.join("npm/monaa-guard/package.json"))?;
    assert_eq!(npm_27["version"], "0.2.7");
    for (_k, v) in npm_27["optionalDependencies"]
        .as_object()
        .ok_or("missing optionalDependencies")?
    {
        assert_eq!(v, "0.2.7");
    }

    let plugin_27 = read_json(&fixture_root.join(".claude-plugin/plugin.json"))?;
    assert_eq!(plugin_27["version"], "0.2.7");
    assert!(plugin_27.get("engines").is_none());

    let market_27 = read_json(&fixture_root.join(".claude-plugin/marketplace.json"))?;
    assert_eq!(market_27["metadata"]["version"], "0.2.7");
    assert_eq!(market_27["plugins"][0]["version"], "0.2.7");
    assert!(market_27.get("engines").is_none());
    assert!(market_27["plugins"][0].get("engines").is_none());

    let bump_back = Command::new("bash")
        .arg(&fixture_script)
        .arg("--skip-claude")
        .arg(orig_ver)
        .current_dir(&fixture_root)
        .output()?;
    assert!(
        bump_back.status.success(),
        "bump back to {orig_ver} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bump_back.stdout),
        String::from_utf8_lossy(&bump_back.stderr)
    );

    for (rel, orig_bytes) in originals {
        let now_bytes = fs::read(fixture_root.join(rel))?;
        assert_eq!(now_bytes, orig_bytes, "roundtrip drifted for {rel}");
    }

    let glama_path = fixture_root.join("glama.json");
    let drifted = fs::read_to_string(&glama_path)?.replace(orig_ver, "9.9.9");
    fs::write(&glama_path, drifted)?;
    let drift_check = Command::new("bash")
        .arg(&fixture_script)
        .arg("--check")
        .current_dir(&fixture_root)
        .output()?;
    assert!(
        !drift_check.status.success(),
        "--check unexpectedly passed after glama.json drift"
    );
    let drift_err = String::from_utf8_lossy(&drift_check.stderr);
    assert!(
        drift_err.contains("glama.json"),
        "stderr missing drifted file: {drift_err}"
    );

    Ok(())
}

#[test]
fn zero_arg_piped_stdin_auto_starts_mcp_stdio_and_serves_initialize() -> DynResult<()> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let workdir = std::env::temp_dir().join(format!(
        "monaa-zero-arg-pipe-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&workdir)?;
    let _guard = TempFixtureDir(workdir.clone());

    let mut child = Command::new(env!("CARGO_BIN_EXE_monaa-guard"))
        .current_dir(&workdir)
        .env("HOME", &workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "zero-arg-pipe-tdd", "version": "1.0" }
            }
        });
        writeln!(stdin, "{init_req}")?;
        stdin.flush()?;
    }

    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "0-arg piped monaa-guard exited {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    let first_line = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or("0-arg piped monaa-guard produced empty stdout")?;
    let resp: Value = serde_json::from_str(first_line)?;
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["serverInfo"]["name"], "monaa-guard");
    assert_eq!(
        resp["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    Ok(())
}
