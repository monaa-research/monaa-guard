#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DIST_DIR=""
LOCAL_BIN=""
OUT_DIR="$ROOT_DIR/target/npm-dist"
RUN_PACK=0

usage() {
  cat <<'EOF' >&2
Usage: scripts/package_npm.sh [--dist-dir DIR | --local-bin FILE] [--out-dir DIR] [--pack]
Stages npm packages (unscoped monaa-guard + 4 Unix packages + @monaaresearch/guard-windows-x64)
from GitHub release artifacts or a local host binary, verifies zero-postinstall invariants
and version parity, and optionally runs `npm pack` into <out-dir>/tarballs.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist-dir) [[ $# -ge 2 ]] || usage; DIST_DIR="$2"; shift 2 ;;
    --local-bin) [[ $# -ge 2 ]] || usage; LOCAL_BIN="$2"; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR="$2"; shift 2 ;;
    --pack) RUN_PACK=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown arg: $1" >&2; usage ;;
  esac
done

if [[ -n "$DIST_DIR" && -n "$LOCAL_BIN" ]]; then
  echo "package_npm.sh: pass either --dist-dir or --local-bin, not both" >&2
  exit 2
fi

CARGO_VER="$(awk -F'"' '/^version *= *"/ {print $2; exit}' "$ROOT_DIR/Cargo.toml")"
if [[ -z "$CARGO_VER" ]]; then
  echo "package_npm.sh: failed reading workspace version from Cargo.toml" >&2
  exit 2
fi

python3 - "$ROOT_DIR" "$CARGO_VER" "$DIST_DIR" "$LOCAL_BIN" "$OUT_DIR" "$RUN_PACK" <<'PY'
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile

root = pathlib.Path(sys.argv[1]).resolve()
cargo_ver = sys.argv[2]
dist_dir = pathlib.Path(sys.argv[3]).resolve() if sys.argv[3] else None
local_bin = pathlib.Path(sys.argv[4]).resolve() if sys.argv[4] else None
out_dir = pathlib.Path(sys.argv[5]).resolve()
run_pack = sys.argv[6] == "1"

PLATFORMS = [
    ("monaa-guard-darwin-arm64", "aarch64-apple-darwin", "tar.gz", "monaa-guard"),
    ("monaa-guard-darwin-x64", "x86_64-apple-darwin", "tar.gz", "monaa-guard"),
    ("monaa-guard-linux-x64-musl", "x86_64-unknown-linux-musl", "tar.gz", "monaa-guard"),
    ("monaa-guard-linux-arm64-gnu", "aarch64-unknown-linux-musl", "tar.gz", "monaa-guard"),
    ("@monaaresearch/guard-windows-x64", "x86_64-pc-windows-gnu", "zip", "monaa-guard.exe"),
]

def pkg_dir_name(pkg_name: str) -> str:
    return pkg_name.split("/")[-1]

# 1. Validate all 6 npm manifests (version parity, zero postinstall/install scripts, pinned optionalDeps)
wrapper_pkg_path = root / "npm" / "monaa-guard" / "package.json"
wrapper_manifest = json.loads(wrapper_pkg_path.read_text(encoding="utf-8"))
assert wrapper_manifest.get("name") == "monaa-guard", "wrapper name must be unscoped `monaa-guard`"
assert wrapper_manifest.get("mcpName") == "io.github.monaa-research/monaa-guard", (
    f"wrapper mcpName mismatch: {wrapper_manifest.get('mcpName')!r}"
)
assert wrapper_manifest.get("version") == cargo_ver, (
    f"wrapper version {wrapper_manifest.get('version')} != Cargo.toml {cargo_ver}"
)
assert not wrapper_manifest.get("scripts"), "wrapper package.json must have zero scripts/postinstall"
assert wrapper_manifest.get("bin") == {"monaa-guard": "./bin/monaa-guard.js"}
opt_deps = wrapper_manifest.get("optionalDependencies", {})
expected_opt = {p[0]: cargo_ver for p in PLATFORMS}
assert opt_deps == expected_opt, f"optionalDependencies mismatch: {opt_deps} != {expected_opt}"

for pkg_name, _, _, _ in PLATFORMS:
    p_path = root / "npm" / "platforms" / pkg_dir_name(pkg_name) / "package.json"
    pm = json.loads(p_path.read_text(encoding="utf-8"))
    assert pm.get("name") == pkg_name
    assert pm.get("version") == cargo_ver, f"{pkg_name} version {pm.get('version')} != {cargo_ver}"
    assert pm.get("preferUnplugged") is True, f"{pkg_name} missing preferUnplugged=true"
    assert not pm.get("scripts"), f"{pkg_name} must have zero scripts/postinstall"
    assert isinstance(pm.get("os"), list) and pm["os"], f"{pkg_name} missing os pin"
    assert isinstance(pm.get("cpu"), list) and pm["cpu"], f"{pkg_name} missing cpu pin"
    if pkg_name.startswith("@"):
        assert pm.get("publishConfig") == {"access": "public"}, (
            f"{pkg_name} must pin publishConfig.access=public"
        )

# 2. Prepare staging layout
packages_out = out_dir / "packages"
tarballs_out = out_dir / "tarballs"
if out_dir.exists():
    shutil.rmtree(out_dir)
packages_out.mkdir(parents=True)
tarballs_out.mkdir(parents=True)

wrapper_stage = packages_out / "monaa-guard"
shutil.copytree(root / "npm" / "monaa-guard", wrapper_stage)
shutil.copy2(root / "LICENSE", wrapper_stage / "LICENSE")
shutil.copy2(root / "README.md", wrapper_stage / "README.md")
os.chmod(wrapper_stage / "bin" / "monaa-guard.js", 0o755)

def host_pkg_name() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "darwin" and mach in ("arm64", "aarch64"):
        return "monaa-guard-darwin-arm64"
    if sys_name == "darwin" and mach in ("x86_64", "amd64"):
        return "monaa-guard-darwin-x64"
    if sys_name == "linux" and mach in ("x86_64", "amd64"):
        return "monaa-guard-linux-x64-musl"
    if sys_name == "linux" and mach in ("arm64", "aarch64"):
        return "monaa-guard-linux-arm64-gnu"
    if sys_name == "windows" and mach in ("x86_64", "amd64"):
        return "@monaaresearch/guard-windows-x64"
    raise SystemExit(f"Unsupported local host {sys_name}-{mach}")

staged_platforms = []
if dist_dir is not None:
    tag = f"v{cargo_ver}"
    for pkg_name, target, ext, bin_name in PLATFORMS:
        archive = dist_dir / f"monaa-guard-{tag}-{target}.{ext}"
        if not archive.is_file():
            raise SystemExit(f"Missing release archive: {archive}")
        p_stage = packages_out / pkg_dir_name(pkg_name)
        shutil.copytree(root / "npm" / "platforms" / pkg_dir_name(pkg_name), p_stage)
        bin_dir = p_stage / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        dest_bin = bin_dir / bin_name
        if ext == "tar.gz":
            with tarfile.open(archive, "r:gz") as tf:
                member = next(
                    (m for m in tf.getmembers() if m.isfile() and pathlib.Path(m.name).name == bin_name),
                    None,
                )
                if member is None:
                    raise SystemExit(f"{bin_name} missing in {archive}")
                extracted = tf.extractfile(member)
                assert extracted is not None
                dest_bin.write_bytes(extracted.read())
        else:
            with zipfile.ZipFile(archive, "r") as zf:
                entry = next(
                    (n for n in zf.namelist() if pathlib.Path(n).name == bin_name),
                    None,
                )
                if entry is None:
                    raise SystemExit(f"{bin_name} missing in {archive}")
                dest_bin.write_bytes(zf.read(entry))
        if not bin_name.endswith(".exe"):
            os.chmod(dest_bin, 0o755)
        shutil.copy2(root / "LICENSE", p_stage / "LICENSE")
        shutil.copy2(root / "README.md", p_stage / "README.md")
        staged_platforms.append(p_stage)
elif local_bin is not None:
    if not local_bin.is_file():
        raise SystemExit(f"Missing local binary: {local_bin}")
    pkg_name = host_pkg_name()
    bin_name = "monaa-guard.exe" if pkg_name.endswith("windows-x64") else "monaa-guard"
    p_stage = packages_out / pkg_dir_name(pkg_name)
    shutil.copytree(root / "npm" / "platforms" / pkg_dir_name(pkg_name), p_stage)
    bin_dir = p_stage / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    dest_bin = bin_dir / bin_name
    shutil.copy2(local_bin, dest_bin)
    if not bin_name.endswith(".exe"):
        os.chmod(dest_bin, 0o755)
    shutil.copy2(root / "LICENSE", p_stage / "LICENSE")
    shutil.copy2(root / "README.md", p_stage / "README.md")
    staged_platforms.append(p_stage)
else:
    for pkg_name, _, _, _ in PLATFORMS:
        p_stage = packages_out / pkg_dir_name(pkg_name)
        shutil.copytree(root / "npm" / "platforms" / pkg_dir_name(pkg_name), p_stage)
        shutil.copy2(root / "LICENSE", p_stage / "LICENSE")
        shutil.copy2(root / "README.md", p_stage / "README.md")
        staged_platforms.append(p_stage)

publish_dirs = staged_platforms + [wrapper_stage]
(out_dir / "publish-order.txt").write_text(
    "\n".join(str(p) for p in publish_dirs) + "\n", encoding="utf-8"
)

if run_pack:
    tarball_paths = []
    for pkg_dir in publish_dirs:
        proc = subprocess.run(
            ["npm", "pack", "--pack-destination", str(tarballs_out)],
            cwd=str(pkg_dir),
            capture_output=True,
            text=True,
            check=True,
        )
        tgz_name = proc.stdout.strip().splitlines()[-1].strip()
        tarball_paths.append(str(tarballs_out / tgz_name))
    (out_dir / "publish-tarballs.txt").write_text(
        "\n".join(tarball_paths) + "\n", encoding="utf-8"
    )

print(
    f"package_npm: OK (version={cargo_ver}, staged={len(publish_dirs)} packages, pack={run_pack}, out={out_dir})"
)
PY
