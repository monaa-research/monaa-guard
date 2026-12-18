"""Field parsing for min, hour, dom, mon, dow expressions."""


def parse_field(expr: str, lo: int, hi: int) -> tuple[bool, set[int]]:
    if expr == "*":
        return True, set(range(lo, hi + 1))
    values: set[int] = set()
    for part in expr.split(","):
        step = 1
        base = part
        if "/" in part:
            base, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError("step must be > 0")
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a_s, b_s = base.split("-", 1)
            a, b = int(a_s), int(b_s)
        else:
            val = int(base)
            if not (lo <= val <= hi):
                raise ValueError(f"value out of bounds: {val}")
            values.add(val)
            continue
        if a < lo or b > hi or a > b:
            raise ValueError(f"range out of bounds: {base}")
        # BUG 1: filters `v % step == 0` instead of stepping `(v - a) % step == 0`
        for v in range(a, b + 1):
            if v % step == 0:
                values.add(v)
    return False, values
