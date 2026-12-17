#!/usr/bin/env python3
"""Sync and monotonically ratchet benchmarks/glama_tdqs_lock.json against live Glama scores."""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

GLAMA_SERVER_URL = "https://glama.ai/mcp/servers/monaa-research/monaa-guard"
LOCK_THRESHOLD = 4.5


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def canonical_tool_sha256(tool: dict) -> str:
    core = {
        k: tool[k]
        for k in ("annotations", "description", "inputSchema", "name", "outputSchema")
        if k in tool
    }
    payload = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_local_tools(root: pathlib.Path, bin_override: str | None) -> list[dict]:
    bin_path = (
        pathlib.Path(bin_override)
        if bin_override
        else root / "target" / "release" / "monaa-guard"
    )
    if not bin_path.is_file():
        raise FileNotFoundError(
            f"monaa-guard binary not found at {bin_path}; pass --bin or build --release"
        )
    proc = subprocess.run(
        [str(bin_path), "mcp"],
        input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
        text=True,
        capture_output=True,
        check=True,
    )
    first_line = proc.stdout.strip().splitlines()[0]
    return json.loads(first_line)["result"]["tools"]


def fetch_glama_tool_score(tool_name: str) -> tuple[float | None, dict[str, int]]:
    url = f"{GLAMA_SERVER_URL}/tools/{tool_name}"
    req = urllib.request.Request(url, headers={"User-Agent": "monaa-glama-ratchet/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8", "replace")
    cleaned = re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", "\n", raw, flags=re.S)
    lines = [html_lib.unescape(ln.strip()) for ln in cleaned.splitlines() if ln.strip()]
    score = None
    axes: dict[str, int] = {}
    for idx, line in enumerate(lines):
        if line == "TDQS" and idx + 2 < len(lines):
            try:
                score = float(lines[idx + 2])
            except ValueError:
                pass
        if (
            line
            in (
                "Behavior",
                "Conciseness",
                "Completeness",
                "Parameters",
                "Purpose",
                "Usage Guidelines",
            )
            and idx + 2 < len(lines)
            and lines[idx + 2] == "/5"
        ):
            try:
                axes[line] = int(lines[idx + 1])
            except ValueError:
                pass
    return score, axes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify local tools match lock hashes and report live Glama scores (default).",
    )
    mode.add_argument(
        "--update",
        action="store_true",
        help="Monotonically ratchet improved live Glama scores upward; fail on regressions.",
    )
    parser.add_argument(
        "--bin",
        default=os.environ.get("MONAA_GUARD_BIN"),
        help="Path to monaa-guard binary (defaults to target/release/monaa-guard).",
    )
    parser.add_argument(
        "--version",
        default="live",
        help="Version tag label to record when ratcheting an improved tool upward in --update mode.",
    )
    args = parser.parse_args()

    root = repo_root()
    lock_path = root / "benchmarks" / "glama_tdqs_lock.json"
    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    lock_tools: dict = lock_doc["tools"]
    local_tools = {t["name"]: t for t in load_local_tools(root, args.bin)}

    regressions: list[str] = []
    hash_mismatches: list[str] = []
    updated_count = 0

    print(
        f"{'Tool':<28} {'LockVer':<7} {'Lock':>5} {'Live':>5} {'Hash':<8} Status"
    )
    print("-" * 82)
    for name, entry in lock_tools.items():
        local = local_tools.get(name)
        if local is None:
            hash_mismatches.append(f"missing local tool `{name}`")
            continue
        actual_sha = canonical_tool_sha256(local)
        expected_sha = entry["canonical_tool_sha256"]
        hash_ok = actual_sha == expected_sha
        lock_score = float(entry["verified_glama_score"])
        try:
            live_score, axes = fetch_glama_tool_score(name)
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"{name:<28} {entry['source_version']:<7} {lock_score:>5.1f} {'ERR':>5} {'OK' if hash_ok else 'DRIFT':<8} fetch error: {exc}")
            if entry.get("locked") and not hash_ok:
                hash_mismatches.append(name)
            continue

        live_disp = f"{live_score:.1f}" if live_score is not None else "N/A"
        status = "OK"
        if entry.get("locked") and not hash_ok:
            hash_mismatches.append(name)
            status = "LOCKED_HASH_DRIFT"
        if live_score is not None and live_score + 1e-9 < lock_score:
            regressions.append(f"{name}: live {live_score:.1f} < locked {lock_score:.1f}")
            status = f"REGRESSED({live_score:.1f}<{lock_score:.1f})"
        elif args.update and live_score is not None:
            if live_score > lock_score + 1e-9:
                entry["verified_glama_score"] = round(live_score, 2)
                entry["canonical_tool_sha256"] = actual_sha
                entry["source_version"] = args.version
                entry["locked"] = bool(entry.get("locked")) or (live_score >= LOCK_THRESHOLD)
                updated_count += 1
                status = f"RATCHETED({lock_score:.1f}->{live_score:.1f})"
            elif not hash_ok and live_score >= lock_score - 1e-9:
                entry["canonical_tool_sha256"] = actual_sha
                entry["source_version"] = args.version
                entry["locked"] = bool(entry.get("locked")) or (live_score >= LOCK_THRESHOLD)
                updated_count += 1
                status = f"HASH_SYNCED({live_score:.1f})"

        axes_str = " ".join(f"{k[:2]}={v}" for k, v in axes.items())
        print(
            f"{name:<28} {entry['source_version']:<7} {lock_score:>5.1f} {live_disp:>5} "
            f"{'OK' if hash_ok else 'DRIFT':<8} {status} [{axes_str}]"
        )

    if args.update:
        if regressions:
            print(
                "\nREFUSING ratchet update due to live score regressions:\n  - "
                + "\n  - ".join(regressions),
                file=sys.stderr,
            )
            return 1
        if updated_count > 0:
            lock_path.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")
            print(f"\nRatcheted {updated_count} tool entry/entries in {lock_path}.")
        else:
            print("\nNo monotonic Glama score increases detected; lock unchanged.")
        return 0

    if hash_mismatches:
        print(
            "\nFAIL: locked tool SHA-256 mismatch: " + ", ".join(hash_mismatches),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
