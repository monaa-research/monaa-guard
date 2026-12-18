"""Line classification helpers for YAML indentation parsing."""


def count_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def parse_scalar(raw: str):
    s = raw.strip()
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return s[1:-1]
    if s.startswith("'") and s.endswith("'") and len(s) >= 2:
        return s[1:-1]
    try:
        return int(s)
    except ValueError:
        return s
