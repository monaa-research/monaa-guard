#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE=""
TARGET_VER=""
SKIP_CARGO_LOCK_CHECK=0
SKIP_CLAUDE_VALIDATE=0

usage() {
  cat <<'EOF' >&2
Usage: scripts/bump_version.sh [--root DIR] (--check | <X.Y.Z>)
Verifies or atomically updates the monaa-guard release version across Cargo,
Cargo.lock, MCP Registry (server.json, glama.json), all 6 npm manifests,
Claude plugin manifests, install scripts, docs, and release workflow.

Options:
  --root DIR            Repository root (defaults to parent of scripts/)
  --check               Verify all manifests match Cargo.toml (exit 1 on drift)
  --skip-cargo-check    Skip Cargo.lock offline verification after bump
  --skip-claude         Skip `claude plugin validate` after bump
  -h, --help            Show this help message
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      [[ $# -ge 2 ]] || usage
      ROOT_DIR="$(cd "$2" && pwd)"
      shift 2
      ;;
    --check)
      [[ -z "$MODE" ]] || usage
      MODE="check"
      shift
      ;;
    --skip-claude)
      SKIP_CLAUDE_VALIDATE=1
      shift
      ;;
    --skip-cargo-check)
      SKIP_CARGO_LOCK_CHECK=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    -*)
      echo "bump_version.sh: unknown option: $1" >&2
      usage
      ;;
    *)
      [[ -z "$MODE" && -z "$TARGET_VER" ]] || usage
      MODE="bump"
      TARGET_VER="$1"
      shift
      ;;
  esac
done

[[ -n "$MODE" ]] || usage

if [[ "$MODE" == "bump" ]]; then
  if ! printf '%s' "$TARGET_VER" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    echo "bump_version.sh: invalid semver '$TARGET_VER' (expected X.Y.Z)" >&2
    exit 2
  fi
fi

python3 - "$ROOT_DIR" "$MODE" "$TARGET_VER" <<'PY'
import json
import os
import pathlib
import re
import tempfile
import sys

root = pathlib.Path(sys.argv[1]).resolve()
mode = sys.argv[2]
target_ver = sys.argv[3]

SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

NPM_PLATFORMS = [
    ("monaa-guard-darwin-arm64", "monaa-guard-darwin-arm64"),
    ("monaa-guard-darwin-x64", "monaa-guard-darwin-x64"),
    ("monaa-guard-linux-x64-musl", "monaa-guard-linux-x64-musl"),
    ("monaa-guard-linux-arm64-gnu", "monaa-guard-linux-arm64-gnu"),
    ("@monaaresearch/guard-windows-x64", "guard-windows-x64"),
]


def read_text(rel: str) -> str:
    p = root / rel
    if not p.is_file():
        raise FileNotFoundError(f"missing required file: {rel}")
    return p.read_text(encoding="utf-8")


def parse_workspace_cargo_version(cargo_toml: str) -> str:
    section = None
    for line in cargo_toml.splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s
            continue
        if section == "[workspace.package]":
            m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', s)
            if m:
                return m.group(1)
    raise ValueError("Cargo.toml missing [workspace.package] version")


def replace_workspace_cargo_version(cargo_toml: str, new_ver: str) -> str:
    section = None
    replaced = False
    out = []
    for line in cargo_toml.splitlines(keepends=True):
        s = line.strip()
        if s.startswith("["):
            section = s
            out.append(line)
            continue
        if section == "[workspace.package]" and re.match(r'^version\s*=\s*"[^"]+"\s*$', s):
            out.append(re.sub(r'"[^"]+"', f'"{new_ver}"', line, count=1))
            replaced = True
            continue
        out.append(line)
    if not replaced:
        raise ValueError("Cargo.toml: failed to locate [workspace.package] version")
    return "".join(out)


def parse_cargo_lock_version(cargo_lock: str) -> str:
    in_pkg = False
    is_target = False
    for line in cargo_lock.splitlines():
        s = line.strip()
        if s == "[[package]]":
            in_pkg = True
            is_target = False
            continue
        if in_pkg and s.startswith("["):
            in_pkg = False
            is_target = False
            continue
        if in_pkg:
            if s == 'name = "monaa-guard"':
                is_target = True
            elif is_target:
                m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', s)
                if m:
                    return m.group(1)
    raise ValueError('Cargo.lock missing [[package]] name = "monaa-guard" version')


def replace_cargo_lock_version(cargo_lock: str, new_ver: str) -> str:
    in_pkg = False
    is_target = False
    targets_updated = 0
    out = []
    for line in cargo_lock.splitlines(keepends=True):
        s = line.strip()
        if s == "[[package]]":
            in_pkg = True
            is_target = False
            out.append(line)
            continue
        if in_pkg and s.startswith("["):
            in_pkg = False
            is_target = False
            out.append(line)
            continue
        if in_pkg:
            if s in ('name = "monaa-guard"', 'name = "monaa-guard-wasm"'):
                is_target = True
                out.append(line)
                continue
            if is_target and re.match(r'^version\s*=\s*"[^"]+"\s*$', s):
                out.append(re.sub(r'"[^"]+"', f'"{new_ver}"', line, count=1))
                targets_updated += 1
                is_target = False
                continue
        out.append(line)
    if targets_updated == 0:
        raise ValueError('Cargo.lock: failed updating name = "monaa-guard" version')
    return "".join(out)


def format_json(obj: object) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def check_repo(expected_ver: str) -> list[str]:
    errs: list[str] = []

    def fail(rel: str, field: str, found: object, expected: object = expected_ver) -> None:
        errs.append(f"{rel} [{field}]: found={found!r}, expected={expected!r}")

    cargo_ver = parse_workspace_cargo_version(read_text("Cargo.toml"))
    if not SEMVER_RE.match(cargo_ver):
        fail("Cargo.toml", "workspace.package.version", cargo_ver, "X.Y.Z semver")
    if cargo_ver != expected_ver:
        fail("Cargo.toml", "workspace.package.version", cargo_ver)

    crate_toml = root / "crates" / "monaa-guard" / "Cargo.toml"
    if crate_toml.is_file():
        ct_txt = crate_toml.read_text(encoding="utf-8")
        if "version.workspace = true" not in ct_txt and f'version = "{expected_ver}"' not in ct_txt:
            fail("crates/monaa-guard/Cargo.toml", "package.version", "missing/mismatched", expected_ver)

    try:
        lock_ver = parse_cargo_lock_version(read_text("Cargo.lock"))
        if lock_ver != expected_ver:
            fail("Cargo.lock", 'package[monaa-guard].version', lock_ver)
    except Exception as exc:
        fail("Cargo.lock", "parse", str(exc))

    srv = json.loads(read_text("server.json"))
    if srv.get("version") != expected_ver:
        fail("server.json", "version", srv.get("version"))
    pkgs = srv.get("packages")
    if not isinstance(pkgs, list) or not pkgs:
        fail("server.json", "packages", "empty/non-list", "non-empty list")
    else:
        npm_count = 0
        mcpb_count = 0
        for i, pkg in enumerate(pkgs):
            if pkg.get("version") != expected_ver:
                fail("server.json", f"packages[{i}].version", pkg.get("version"))
            reg_type = pkg.get("registryType")
            ident = str(pkg.get("identifier", ""))
            if reg_type == "npm":
                npm_count += 1
                if ident != "monaa-guard":
                    fail("server.json", f"packages[{i}].identifier", ident, "monaa-guard")
                if "registryBaseUrl" in pkg:
                    fail("server.json", f"packages[{i}].registryBaseUrl", pkg.get("registryBaseUrl"), "omitted")
            elif reg_type == "mcpb":
                mcpb_count += 1
                tag_prefix = f"/releases/download/v{expected_ver}/monaa-guard-v{expected_ver}-"
                if tag_prefix not in ident:
                    fail("server.json", f"packages[{i}].identifier", ident, f"*{tag_prefix}*")
                sha = str(pkg.get("fileSha256", ""))
                if not SHA256_HEX_RE.match(sha):
                    fail("server.json", f"packages[{i}].fileSha256", sha, "64-char hex sha256")
            else:
                fail("server.json", f"packages[{i}].registryType", reg_type, "npm|mcpb")
        if npm_count != 1 or mcpb_count != 5:
            fail("server.json", "packages.counts", f"npm={npm_count},mcpb={mcpb_count}", "npm=1,mcpb=5")

    glama = json.loads(read_text("glama.json"))
    if glama.get("version") != expected_ver:
        fail("glama.json", "version", glama.get("version"))

    wrapper = json.loads(read_text("npm/monaa-guard/package.json"))
    if wrapper.get("version") != expected_ver:
        fail("npm/monaa-guard/package.json", "version", wrapper.get("version"))
    if wrapper.get("mcpName") != srv.get("name"):
        fail("npm/monaa-guard/package.json", "mcpName", wrapper.get("mcpName"), srv.get("name"))
    opt = wrapper.get("optionalDependencies")
    if not isinstance(opt, dict):
        fail("npm/monaa-guard/package.json", "optionalDependencies", opt, "object")
    else:
        expected_names = {pkg_name for pkg_name, _ in NPM_PLATFORMS}
        if set(opt.keys()) != expected_names:
            fail("npm/monaa-guard/package.json", "optionalDependencies.keys", sorted(opt.keys()), sorted(expected_names))
        for pkg_name, dir_name in NPM_PLATFORMS:
            if opt.get(pkg_name) != expected_ver:
                fail("npm/monaa-guard/package.json", f"optionalDependencies.{pkg_name}", opt.get(pkg_name))
            plat_rel = f"npm/platforms/{dir_name}/package.json"
            plat = json.loads(read_text(plat_rel))
            if plat.get("name") != pkg_name:
                fail(plat_rel, "name", plat.get("name"), pkg_name)
            if plat.get("version") != expected_ver:
                fail(plat_rel, "version", plat.get("version"))

    plugin = json.loads(read_text(".claude-plugin/plugin.json"))
    if plugin.get("version") != expected_ver:
        fail(".claude-plugin/plugin.json", "version", plugin.get("version"))
    if "engines" in plugin:
        fail(".claude-plugin/plugin.json", "engines", plugin.get("engines"), "omitted")

    market = json.loads(read_text(".claude-plugin/marketplace.json"))
    if "engines" in market:
        fail(".claude-plugin/marketplace.json", "engines", market.get("engines"), "omitted")
    if market.get("metadata", {}).get("version") != expected_ver:
        fail(".claude-plugin/marketplace.json", "metadata.version", market.get("metadata", {}).get("version"))
    m_plugins = market.get("plugins", [])
    if not isinstance(m_plugins, list) or not m_plugins:
        fail(".claude-plugin/marketplace.json", "plugins", m_plugins, "non-empty list")
    else:
        for i, entry in enumerate(m_plugins):
            if entry.get("version") != expected_ver:
                fail(".claude-plugin/marketplace.json", f"plugins[{i}].version", entry.get("version"))
            if "engines" in entry:
                fail(".claude-plugin/marketplace.json", f"plugins[{i}].engines", entry.get("engines"), "omitted")

    ish = read_text("install.sh")
    m = re.search(r'^DEFAULT_VERSION="v([^"]+)"\s*$', ish, re.MULTILINE)
    if not m or m.group(1) != expected_ver:
        fail("install.sh", "DEFAULT_VERSION", m.group(1) if m else None, expected_ver)

    ips = read_text("install.ps1")
    m = re.search(r"^\$DefaultVersion\s*=\s*'v([^']+)'\s*$", ips, re.MULTILINE)
    if not m or m.group(1) != expected_ver:
        fail("install.ps1", "$DefaultVersion", m.group(1) if m else None, expected_ver)

    sec = read_text("SECURITY.md")
    m_lat = re.search(
        r"^\|\s*`([^`]+)`\s*\(latest\)\s*\|\s*Active\s*\|\s*GitHub Releases \(`SHA256SUMS\.txt`\), `crates\.io`, `npm`, MCP Registry \(`([^`]+)`\)\s*\|$",
        sec,
        re.MULTILINE,
    )
    if not m_lat or m_lat.group(1) != expected_ver or m_lat.group(2) != expected_ver:
        fail("SECURITY.md", "latest row", m_lat.groups() if m_lat else None, (expected_ver, expected_ver))
    m_old = re.search(
        r"^\|\s*`<\s*([^`]+)`\s*\|\s*Upgrade to `([^`]+)`\s*\|\s*GitHub Releases \(`v([^`]+)` `\.mcpb` & tarballs\)\s*\|$",
        sec,
        re.MULTILINE,
    )
    if not m_old or any(g != expected_ver for g in m_old.groups()):
        fail("SECURITY.md", "upgrade row", m_old.groups() if m_old else None, (expected_ver, expected_ver, expected_ver))

    agents = read_text("AGENTS.md").splitlines()
    m = re.match(r"^# AGENTS\.md .*`monaa-guard v([0-9]+\.[0-9]+\.[0-9]+)`$", agents[0] if agents else "")
    if not m or m.group(1) != expected_ver:
        fail("AGENTS.md", "H1 version", m.group(1) if m else None)

    claude_md = read_text("CLAUDE.md").splitlines()
    m = re.match(r"^# CLAUDE\.md .*`monaa-guard v([0-9]+\.[0-9]+\.[0-9]+)`$", claude_md[0] if claude_md else "")
    if not m or m.group(1) != expected_ver:
        fail("CLAUDE.md", "H1 version", m.group(1) if m else None)

    readme = read_text("README.md")
    m_reg = re.search(r"MCP%20Registry-v([0-9]+\.[0-9]+\.[0-9]+)%20", readme)
    if not m_reg or m_reg.group(1) != expected_ver:
        fail("README.md", "MCP Registry badge", m_reg.group(1) if m_reg else None)
    m_rel = re.search(
        r"\[!\[Release v([0-9]+\.[0-9]+\.[0-9]+)\]\(https://img\.shields\.io/badge/release-v([0-9]+\.[0-9]+\.[0-9]+)-[^)]+\)\]\(https://github\.com/monaa-research/monaa-guard/releases/tag/v([0-9]+\.[0-9]+\.[0-9]+)\)",
        readme,
    )
    if not m_rel or any(g != expected_ver for g in m_rel.groups()):
        fail("README.md", "Release badge", m_rel.groups() if m_rel else None, (expected_ver, expected_ver, expected_ver))
    m_q = re.search(r"Resolves the latest release \(`v([0-9]+\.[0-9]+\.[0-9]+)`\)", readme)
    if not m_q or m_q.group(1) != expected_ver:
        fail("README.md", "Quickstart latest release", m_q.group(1) if m_q else None)

    rel_yml = read_text(".github/workflows/release.yml")
    m_desc = re.search(r"^\s*description:\s*'Release tag to publish \(e\.g\. v([0-9]+\.[0-9]+\.[0-9]+)\)'\s*$", rel_yml, re.MULTILINE)
    m_def = re.search(r"^\s*default:\s*'v([0-9]+\.[0-9]+\.[0-9]+)'\s*$", rel_yml, re.MULTILINE)
    if not m_desc or m_desc.group(1) != expected_ver:
        fail(".github/workflows/release.yml", "workflow_dispatch.inputs.tag.description", m_desc.group(1) if m_desc else None)
    if not m_def or m_def.group(1) != expected_ver:
        fail(".github/workflows/release.yml", "workflow_dispatch.inputs.tag.default", m_def.group(1) if m_def else None)

    return errs


def prepare_updates(new_ver: str) -> dict[str, str]:
    crate_toml = root / "crates" / "monaa-guard" / "Cargo.toml"
    if crate_toml.is_file() and "version.workspace = true" not in crate_toml.read_text(encoding="utf-8"):
        raise ValueError("crates/monaa-guard/Cargo.toml must inherit version.workspace = true")

    updates: dict[str, str] = {}

    updates["Cargo.toml"] = replace_workspace_cargo_version(read_text("Cargo.toml"), new_ver)
    updates["Cargo.lock"] = replace_cargo_lock_version(read_text("Cargo.lock"), new_ver)

    srv = json.loads(read_text("server.json"))
    srv["version"] = new_ver
    for i, pkg in enumerate(srv.get("packages", [])):
        pkg["version"] = new_ver
        if pkg.get("registryType") == "npm":
            continue
        ident = str(pkg.get("identifier", ""))
        new_ident, count = re.subn(
            r"(/releases/download/)v[0-9]+\.[0-9]+\.[0-9]+(/monaa-guard-)v[0-9]+\.[0-9]+\.[0-9]+(-)",
            rf"\g<1>v{new_ver}\g<2>v{new_ver}\g<3>",
            ident,
        )
        if count != 1:
            raise ValueError(f"server.json packages[{i}].identifier unexpected format: {ident}")
        pkg["identifier"] = new_ident
    updates["server.json"] = format_json(srv)

    glama = json.loads(read_text("glama.json"))
    glama["version"] = new_ver
    updates["glama.json"] = format_json(glama)

    wrapper = json.loads(read_text("npm/monaa-guard/package.json"))
    wrapper["version"] = new_ver
    opt = wrapper.get("optionalDependencies")
    if not isinstance(opt, dict):
        raise ValueError("npm/monaa-guard/package.json missing optionalDependencies")
    for pkg_name, dir_name in NPM_PLATFORMS:
        if pkg_name not in opt:
            raise ValueError(f"npm/monaa-guard/package.json missing optionalDependency {pkg_name}")
        opt[pkg_name] = new_ver
        plat_rel = f"npm/platforms/{dir_name}/package.json"
        plat = json.loads(read_text(plat_rel))
        plat["version"] = new_ver
        updates[plat_rel] = format_json(plat)
    updates["npm/monaa-guard/package.json"] = format_json(wrapper)

    plugin = json.loads(read_text(".claude-plugin/plugin.json"))
    if "engines" in plugin:
        raise ValueError(".claude-plugin/plugin.json unexpectedly contains engines")
    plugin["version"] = new_ver
    updates[".claude-plugin/plugin.json"] = format_json(plugin)

    market = json.loads(read_text(".claude-plugin/marketplace.json"))
    if "engines" in market or "metadata" not in market:
        raise ValueError(".claude-plugin/marketplace.json unexpected schema")
    market["metadata"]["version"] = new_ver
    for entry in market.get("plugins", []):
        if "engines" in entry:
            raise ValueError(".claude-plugin/marketplace.json plugin entry unexpectedly contains engines")
        entry["version"] = new_ver
    updates[".claude-plugin/marketplace.json"] = format_json(market)

    ish = read_text("install.sh")
    ish_new, n = re.subn(r'^(DEFAULT_VERSION="v)[^"]+(")$', rf'\g<1>{new_ver}\g<2>', ish, count=1, flags=re.MULTILINE)
    if n != 1:
        raise ValueError("install.sh missing DEFAULT_VERSION assignment")
    updates["install.sh"] = ish_new

    ips = read_text("install.ps1")
    ips_new, n = re.subn(r"^(\$DefaultVersion\s*=\s*'v)[^']+(')$", rf"\g<1>{new_ver}\g<2>", ips, count=1, flags=re.MULTILINE)
    if n != 1:
        raise ValueError("install.ps1 missing $DefaultVersion assignment")
    updates["install.ps1"] = ips_new

    sec = read_text("SECURITY.md")
    sec_new, n1 = re.subn(
        r"^(\|\s*`)[^`]+(`\s*\(latest\)\s*\|\s*Active\s*\|\s*GitHub Releases \(`SHA256SUMS\.txt`\), `crates\.io`, `npm`, MCP Registry \(`)[^`]+(`\)\s*\|)$",
        rf"\g<1>{new_ver}\g<2>{new_ver}\g<3>",
        sec,
        count=1,
        flags=re.MULTILINE,
    )
    sec_new, n2 = re.subn(
        r"^(\|\s*`<\s*)[^`]+(`\s*\|\s*Upgrade to `)[^`]+(`\s*\|\s*GitHub Releases \(`v)[^`]+(`\s+`\.mcpb` & tarballs\)\s*\|)$",
        rf"\g<1>{new_ver}\g<2>{new_ver}\g<3>{new_ver}\g<4>",
        sec_new,
        count=1,
        flags=re.MULTILINE,
    )
    if n1 != 1 or n2 != 1:
        raise ValueError("SECURITY.md Supported Versions table did not match expected rows")
    updates["SECURITY.md"] = sec_new

    agents = read_text("AGENTS.md")
    agents_new, n = re.subn(
        r"^(# AGENTS\.md .*`monaa-guard v)[0-9]+\.[0-9]+\.[0-9]+(`)$",
        rf"\g<1>{new_ver}\g<2>",
        agents,
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise ValueError("AGENTS.md H1 header missing monaa-guard vX.Y.Z")
    updates["AGENTS.md"] = agents_new

    claude_md = read_text("CLAUDE.md")
    claude_new, n = re.subn(
        r"^(# CLAUDE\.md .*`monaa-guard v)[0-9]+\.[0-9]+\.[0-9]+(`)$",
        rf"\g<1>{new_ver}\g<2>",
        claude_md,
        count=1,
        flags=re.MULTILINE,
    )
    if n != 1:
        raise ValueError("CLAUDE.md H1 header missing monaa-guard vX.Y.Z")
    updates["CLAUDE.md"] = claude_new

    readme = read_text("README.md")
    readme_new, n1 = re.subn(r"(MCP%20Registry-v)[0-9]+\.[0-9]+\.[0-9]+(%20)", rf"\g<1>{new_ver}\g<2>", readme, count=1)
    readme_new, n2 = re.subn(
        r"(\[!\[Release v)[0-9]+\.[0-9]+\.[0-9]+(\]\(https://img\.shields\.io/badge/release-v)[0-9]+\.[0-9]+\.[0-9]+(-[^)]+\)\]\(https://github\.com/monaa-research/monaa-guard/releases/tag/v)[0-9]+\.[0-9]+\.[0-9]+(\))",
        rf"\g<1>{new_ver}\g<2>{new_ver}\g<3>{new_ver}\g<4>",
        readme_new,
        count=1,
    )
    readme_new, n3 = re.subn(
        r"(Resolves the latest release \(`v)[0-9]+\.[0-9]+\.[0-9]+(`\))",
        rf"\g<1>{new_ver}\g<2>",
        readme_new,
        count=1,
    )
    if n1 != 1 or n2 != 1 or n3 != 1:
        raise ValueError(f"README.md current-release markers mismatch (counts={n1},{n2},{n3})")
    updates["README.md"] = readme_new

    rel_yml = read_text(".github/workflows/release.yml")
    rel_new, n1 = re.subn(
        r"^(\s*description:\s*'Release tag to publish \(e\.g\. v)[0-9]+\.[0-9]+\.[0-9]+(\)'\s*)$",
        rf"\g<1>{new_ver}\g<2>",
        rel_yml,
        count=1,
        flags=re.MULTILINE,
    )
    rel_new, n2 = re.subn(
        r"^(\s*default:\s*'v)[0-9]+\.[0-9]+\.[0-9]+('\s*)$",
        rf"\g<1>{new_ver}\g<2>",
        rel_new,
        count=1,
        flags=re.MULTILINE,
    )
    if n1 != 1 or n2 != 1:
        raise ValueError(".github/workflows/release.yml tag input defaults missing")
    updates[".github/workflows/release.yml"] = rel_new

    return updates


def atomic_write_all(updates: dict[str, str]) -> None:
    backups: dict[pathlib.Path, tuple[bytes, int]] = {}
    for rel in updates:
        p = root / rel
        backups[p] = (p.read_bytes(), p.stat().st_mode)

    try:
        for rel, new_text in updates.items():
            p = root / rel
            mode_bits = backups[p][1]
            fd, tmp_name = tempfile.mkstemp(prefix=".bump-", dir=str(p.parent))
            tmp_path = pathlib.Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new_text)
                os.chmod(tmp_path, mode_bits)
                os.replace(tmp_path, p)
            except BaseException:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
                raise
    except BaseException:
        for p, (orig_bytes, mode_bits) in backups.items():
            fd, tmp_name = tempfile.mkstemp(prefix=".rollback-", dir=str(p.parent))
            tmp_path = pathlib.Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(orig_bytes)
                os.chmod(tmp_path, mode_bits)
                os.replace(tmp_path, p)
            except BaseException:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
        raise


if mode == "check":
    canonical = parse_workspace_cargo_version(read_text("Cargo.toml"))
    errors = check_repo(canonical)
    if errors:
        print(f"VERSION DRIFT DETECTED (canonical Cargo.toml={canonical}):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)
    print(f"bump_version.sh --check: PASS (19 files synchronized at {canonical})")
    sys.exit(0)

if mode == "bump":
    prepared = prepare_updates(target_ver)
    atomic_write_all(prepared)
    errors = check_repo(target_ver)
    if errors:
        print("POST-BUMP VERIFICATION FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)
    print(f"bump_version.sh: updated {len(prepared)} files cleanly to {target_ver}")
PY

if [[ "$MODE" == "bump" ]]; then
  if [[ "$SKIP_CARGO_LOCK_CHECK" -eq 0 && -f "$ROOT_DIR/crates/monaa-guard/Cargo.toml" && -d "$ROOT_DIR/crates/monaa-guard/src" ]] && command -v cargo >/dev/null 2>&1; then
    (
      cd "$ROOT_DIR"
      cargo update -p monaa-guard --offline >/dev/null 2>&1 || true
      if [[ -f "$ROOT_DIR/crates/monaa-guard-wasm/Cargo.toml" ]]; then
        cargo update -p monaa-guard-wasm --offline >/dev/null 2>&1 || true
      fi
      cargo metadata --format-version=1 --locked --offline --no-deps >/dev/null
    )
    echo "bump_version.sh: Cargo.lock verified (--locked --offline)"
  fi

  # Re-run strict drift check after Cargo.lock update
  bash "$0" --root "$ROOT_DIR" --check

  if [[ "$SKIP_CLAUDE_VALIDATE" -eq 0 ]] && command -v claude >/dev/null 2>&1; then
    claude plugin validate "$ROOT_DIR"
  fi
fi
