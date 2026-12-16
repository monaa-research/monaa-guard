#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;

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
    assert!(bin_js.contains("cargo install monaa-guard"));
    assert!(bin_js.contains("https://monaa.dev/mcp"));

    // 6. Registry manifest version sync
    let server_json = read_json(&root.join("server.json"))?;
    assert_eq!(server_json["version"], expected_ver);
    let glama_json = read_json(&root.join("glama.json"))?;
    assert_eq!(glama_json["version"], expected_ver);

    Ok(())
}
