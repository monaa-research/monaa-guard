"""Unified diff generator with GNU diff / git-compatible @@ headers."""

import difflib


def format_range_unified(start: int, stop: int) -> str:
    beginning = start + 1
    length = stop - start
    if length == 1:
        return f"{beginning}"
    # BUG 1: for length == 0 (pure insert/delete), git uses `start` (0-based anchor), not `start + 1`
    return f"{beginning},{length}"


def generate_hunks(a: list[str], b: list[str], context: int = 3) -> list[str]:
    sm = difflib.SequenceMatcher(None, a, b)
    # BUG 2: does not merge adjacent change regions within `context` lines (uses 0-context raw opcodes)
    hunks: list[str] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        ci1 = max(0, i1 - context)
        ci2 = min(len(a), i2 + context)
        cj1 = max(0, j1 - context)
        cj2 = min(len(b), j2 + context)
        header = f"@@ -{format_range_unified(ci1, ci2)} +{format_range_unified(cj1, cj2)} @@"
        lines = [header]
        for k in range(ci1, i1):
            lines.append(" " + a[k])
        for k in range(i1, i2):
            lines.append("-" + a[k])
        for k in range(j1, j2):
            lines.append("+" + b[k])
        for k in range(i2, ci2):
            lines.append(" " + a[k])
        hunks.append("\n".join(lines))
    return hunks
