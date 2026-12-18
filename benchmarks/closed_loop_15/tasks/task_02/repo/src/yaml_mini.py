"""Nested mapping and folded-scalar YAML parser."""

from .scanner import count_indent, parse_scalar


def parse_yaml_mapping(text: str) -> dict:
    root: dict = {}
    stack: list[tuple[int, dict]] = [(0, root)]
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = count_indent(raw)
        # BUG 1: pops at most one frame instead of unwinding all deeper indents
        if indent < stack[-1][0] and len(stack) > 1:
            stack.pop()
        stripped = raw.strip()
        if ":" not in stripped:
            continue
        key, val_part = stripped.split(":", 1)
        key = key.strip()
        val_s = val_part.strip()
        target = stack[-1][1]
        if val_s == ">":
            block_lines: list[str] = []
            block_indent = None
            while i < len(lines):
                nxt = lines[i]
                if not nxt.strip():
                    # BUG 2: skips empty line instead of preserving paragraph break
                    i += 1
                    continue
                n_ind = count_indent(nxt)
                if n_ind <= indent:
                    break
                if block_indent is None:
                    block_indent = n_ind
                block_lines.append(nxt[block_indent:].strip())
                i += 1
            target[key] = " ".join(block_lines)
        elif val_s == "":
            child: dict = {}
            target[key] = child
            stack.append((indent + 2, child))
        else:
            target[key] = parse_scalar(val_s)
    return root
