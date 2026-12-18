"""SequenceMatcher opcode grouping helpers."""

import difflib


def compute_edit_groups(a: list[str], b: list[str], n: int = 3):
    sm = difflib.SequenceMatcher(None, a, b)
    return list(sm.get_opcodes())
