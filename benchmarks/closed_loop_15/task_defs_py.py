"""Five executable Python bugfix repositories and long-horizon trajectories."""

PYTHON_TASKS = [
    {
        "id": "task_01",
        "name": "py_gf256_rs_poly",
        "language": "python",
        "title": "Fix GF(256) QR primitive polynomial and short-message RS remainder padding",
        "test_cmd": "python3 -m unittest discover -s tests -v",
        "problem_statement": (
            "Our QR ISO/IEC 18004 Reed-Solomon encoder produces mismatched ECC bytes "
            "and fails generator polynomial root checks. Investigate `src/gf256.py` and "
            "`src/rs.py` and make `python3 -m unittest discover -s tests -v` pass."
        ),
        "broken_files": {
            "src/__init__.py": '"""Reed-Solomon GF(256) QR error correction package."""\n',
            "src/gf256.py": '''"""Galois Field GF(2^8) arithmetic helpers."""

# BUG: uses AES polynomial 0x11B instead of QR ISO/IEC 18004 0x11D
PRIMITIVE_POLY = 0x11B

EXP = [0] * 512
LOG = [0] * 256


def _init_tables() -> None:
    x = 1
    for i in range(255):
        EXP[i] = x
        LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= PRIMITIVE_POLY
    for i in range(255, 512):
        EXP[i] = EXP[i - 255]


_init_tables()


def gf_mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return EXP[LOG[x] + LOG[y]]


def gf_pow(x: int, power: int) -> int:
    return EXP[(LOG[x] * power) % 255]


def gf_poly_mul(p: list[int], q: list[int]) -> list[int]:
    r = [0] * (len(p) + len(q) - 1)
    for j, qj in enumerate(q):
        for i, pi in enumerate(p):
            r[i + j] ^= gf_mul(pi, qj)
    return r


def gf_poly_eval(poly: list[int], x: int) -> int:
    y = poly[0]
    for coeff in poly[1:]:
        y = gf_mul(y, x) ^ coeff
    return y
''',
            "src/rs.py": '''"""Reed-Solomon generator polynomial and systematic message encoding."""

from .gf256 import gf_mul, gf_poly_eval, gf_poly_mul, gf_pow


def rs_generator_poly(nsym: int) -> list[int]:
    g = [1]
    for i in range(nsym):
        g = gf_poly_mul(g, [1, gf_pow(2, i)])
    return g


def gf_poly_div_rem(dividend: list[int], divisor: list[int]) -> list[int]:
    out = list(dividend)
    for i in range(len(dividend) - len(divisor) + 1):
        coef = out[i]
        if coef != 0:
            for j in range(1, len(divisor)):
                if divisor[j] != 0:
                    out[i + j] ^= gf_mul(divisor[j], coef)
    sep = -(len(divisor) - 1)
    return out[sep:]


def rs_encode_msg(msg_in: list[int], nsym: int) -> list[int]:
    gen = rs_generator_poly(nsym)
    # BUG: omits zero-padding when msg_in + [0]*nsym is shorter than divisor edge case
    rem = gf_poly_div_rem(msg_in, gen) if len(msg_in) >= len(gen) else gf_poly_div_rem(msg_in + [0] * nsym, gen)
    return list(msg_in) + rem


def rs_syndromes(msg: list[int], nsym: int) -> list[int]:
    return [gf_poly_eval(msg, gf_pow(2, i)) for i in range(nsym)]
''',
            "tests/__init__.py": "",
            "tests/test_rs.py": '''import unittest
from src.gf256 import PRIMITIVE_POLY, gf_mul, gf_poly_eval, gf_pow
from src.rs import rs_encode_msg, rs_generator_poly, rs_syndromes


class ReedSolomonTests(unittest.TestCase):
    def test_qr_primitive_polynomial_is_0x11d(self) -> None:
        self.assertEqual(PRIMITIVE_POLY, 0x11D)
        # QR generator polynomial nsym=7 per ISO/IEC 18004 Annex A
        self.assertEqual(rs_generator_poly(7), [1, 127, 122, 154, 164, 11, 68, 117])

    def test_generator_roots_vanish(self) -> None:
        gen = rs_generator_poly(10)
        for i in range(10):
            self.assertEqual(gf_poly_eval(gen, gf_pow(2, i)), 0)

    def test_encode_short_and_long_messages_zero_syndromes(self) -> None:
        for msg in ([16, 32, 12, 86, 97], [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]):
            enc = rs_encode_msg(msg, 10)
            self.assertEqual(len(enc), len(msg) + 10)
            self.assertEqual(rs_syndromes(enc, 10), [0] * 10)

    def test_known_version1_m_vector(self) -> None:
        data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
        enc = rs_encode_msg(data, 10)
        self.assertEqual(enc[-10:], [196, 35, 39, 119, 235, 215, 231, 226, 93, 23])

    def test_gf_mul_identities(self) -> None:
        self.assertEqual(gf_mul(0, 173), 0)
        self.assertEqual(gf_mul(173, 1), 173)
''',
        },
        "fixed_files": {
            "src/gf256.py": '''"""Galois Field GF(2^8) arithmetic helpers."""

PRIMITIVE_POLY = 0x11D

EXP = [0] * 512
LOG = [0] * 256


def _init_tables() -> None:
    x = 1
    for i in range(255):
        EXP[i] = x
        LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= PRIMITIVE_POLY
    for i in range(255, 512):
        EXP[i] = EXP[i - 255]


_init_tables()


def gf_mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return EXP[LOG[x] + LOG[y]]


def gf_pow(x: int, power: int) -> int:
    return EXP[(LOG[x] * power) % 255]


def gf_poly_mul(p: list[int], q: list[int]) -> list[int]:
    r = [0] * (len(p) + len(q) - 1)
    for j, qj in enumerate(q):
        for i, pi in enumerate(p):
            r[i + j] ^= gf_mul(pi, qj)
    return r


def gf_poly_eval(poly: list[int], x: int) -> int:
    y = poly[0]
    for coeff in poly[1:]:
        y = gf_mul(y, x) ^ coeff
    return y
''',
            "src/rs.py": '''"""Reed-Solomon generator polynomial and systematic message encoding."""

from .gf256 import gf_mul, gf_poly_eval, gf_poly_mul, gf_pow


def rs_generator_poly(nsym: int) -> list[int]:
    g = [1]
    for i in range(nsym):
        g = gf_poly_mul(g, [1, gf_pow(2, i)])
    return g


def gf_poly_div_rem(dividend: list[int], divisor: list[int]) -> list[int]:
    out = list(dividend)
    for i in range(len(dividend) - len(divisor) + 1):
        coef = out[i]
        if coef != 0:
            for j in range(1, len(divisor)):
                if divisor[j] != 0:
                    out[i + j] ^= gf_mul(divisor[j], coef)
    sep = -(len(divisor) - 1)
    return out[sep:]


def rs_encode_msg(msg_in: list[int], nsym: int) -> list[int]:
    gen = rs_generator_poly(nsym)
    rem = gf_poly_div_rem(list(msg_in) + [0] * nsym, gen)
    return list(msg_in) + rem


def rs_syndromes(msg: list[int], nsym: int) -> list[int]:
    return [gf_poly_eval(msg, gf_pow(2, i)) for i in range(nsym)]
''',
        },
        "steps": [
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("pre_test", None), "needles": ["test_qr_primitive_polynomial_is_0x11d", "0x11d != 283"], "thought": "Let's execute the unit test suite first to reproduce the GF(256) polynomial and syndrome assertion failures before inspecting the encoder files."},
            {"bash_cmd": "nl -ba src/gf256.py && nl -ba src/rs.py", "artifact": ("repo_all", None), "query": "PRIMITIVE_POLY rs_encode_msg gf_poly_div_rem", "token_budget": 900, "needles": ["PRIMITIVE_POLY", "rs_encode_msg"], "thought": "Inspecting src/gf256.py and src/rs.py shows PRIMITIVE_POLY is set to AES 0x11B instead of 0x11D and rs_encode_msg skips appending [0] * nsym when len(msg_in) >= len(gen)."},
            {"bash_cmd": "cat crates/monaa-guard/src/share_card.rs | head -n 260 && wc -l Cargo.lock", "artifact": ("guard_src", "share_card.rs:1-320"), "query": "PRIMITIVE_POLY GF_POLY_MUL ISO 18004", "token_budget": 600, "needles": ["encode_qr_matrix"], "thought": "Comparing against the reference ISO/IEC 18004 GF(256) QR implementation in monaa-guard confirms 0x11D and padded systematic message polynomial division."},
            {"bash_cmd": "cat Cargo.lock | head -n 520", "artifact": ("cargo_lock", (0, 140)), "query": "monaa-guard version sha256", "token_budget": 700, "needles": ["monaa-guard"], "thought": "Checking Cargo.lock workspace dependencies to verify no external encoder package conflict exists before preparing the minimal fix."},
            {"bash_cmd": "git show eb79262 | head -n 480", "artifact": ("git_show", ("eb79262", 18000)), "query": "PRIMITIVE_POLY 0x11D rs_encode", "token_budget": 650, "needles": ["eb79262"], "thought": "Reviewing commit eb79262 confirms the exact generator polynomial constants and parity shift behavior for QR codewords."},
            {"bash_cmd": "git diff -U3 src/gf256.py src/rs.py", "artifact": ("patch", None), "query": "PRIMITIVE_POLY rs_encode_msg", "token_budget": 700, "needles": ["0x11D", "msg_in"], "thought": "Applied 0x11D to src/gf256.py and systematic zero-extension to src/rs.py; inspecting the minimal unified diff prior to running tests."},
            {"bash_cmd": "python3 -m unittest discover -s tests -v && cat tests/test_rs.py", "artifact": ("post_test", None), "needles": ["OK"], "thought": "Re-running the full Reed-Solomon unit test suite confirms all 5 ISO/IEC 18004 and short-message zero-syndrome assertions pass cleanly."},
        ],
    },
    {
        "id": "task_02",
        "name": "py_yaml_indent",
        "language": "python",
        "title": "Fix multi-level dedent stack unwind and folded scalar paragraphs in YAML parser",
        "test_cmd": "python3 -m unittest discover -s tests -v",
        "problem_statement": (
            "Our minimal YAML subset parser fails when jumping directly from a deeply "
            "nested mapping back to root indentation, and collapses blank paragraph lines "
            "inside `>` folded scalars. Fix `src/yaml_mini.py`."
        ),
        "broken_files": {
            "src/__init__.py": '"""Minimal deterministic YAML config parser."""\n',
            "src/scanner.py": '''"""Line classification helpers for YAML indentation parsing."""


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
''',
            "src/yaml_mini.py": '''"""Nested mapping and folded-scalar YAML parser."""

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
''',
            "tests/__init__.py": "",
            "tests/test_yaml.py": '''import unittest
from src.yaml_mini import parse_yaml_mapping


class YamlMiniTests(unittest.TestCase):
    def test_multi_level_dedent_returns_to_root(self) -> None:
        doc = """
extensions:
  monaa-guard:
    env:
      LOG_LEVEL: info
      ENABLED: true
telemetry: false
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed["extensions"]["monaa-guard"]["env"]["ENABLED"], True)
        self.assertIn("telemetry", parsed)
        self.assertEqual(parsed["telemetry"], False)

    def test_folded_scalar_preserves_paragraph_newline(self) -> None:
        doc = """
description: >
  first line wraps
  second line

  second paragraph
version: 2
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed["description"], "first line wraps second line\\nsecond paragraph")
        self.assertEqual(parsed["version"], 2)

    def test_comments_and_quotes(self) -> None:
        doc = """
# Header comment
name: "monaa-guard"
retries: 3
"""
        parsed = parse_yaml_mapping(doc)
        self.assertEqual(parsed, {"name": "monaa-guard", "retries": 3})
''',
        },
        "fixed_files": {
            "src/yaml_mini.py": '''"""Nested mapping and folded-scalar YAML parser."""

from .scanner import count_indent, parse_scalar


def _join_folded(lines: list[str]) -> str:
    paragraphs: list[str] = []
    cur: list[str] = []
    for ln in lines:
        if ln == "":
            if cur:
                paragraphs.append(" ".join(cur))
                cur = []
            elif paragraphs:
                paragraphs.append("")
        else:
            cur.append(ln)
    if cur:
        paragraphs.append(" ".join(cur))
    return "\\n".join(paragraphs)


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
        while len(stack) > 1 and indent < stack[-1][0]:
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
                    block_lines.append("")
                    i += 1
                    continue
                n_ind = count_indent(nxt)
                if n_ind <= indent:
                    break
                if block_indent is None:
                    block_indent = n_ind
                block_lines.append(nxt[block_indent:].strip())
                i += 1
            target[key] = _join_folded(block_lines)
        elif val_s == "":
            child: dict = {}
            target[key] = child
            stack.append((indent + 2, child))
        else:
            target[key] = parse_scalar(val_s)
    return root
''',
        },
        "steps": [
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("pre_test", None), "needles": ["test_multi_level_dedent_returns_to_root", "telemetry"], "thought": "Running the YAML parser tests shows telemetry incorrectly nested inside env and folded paragraph newlines dropped."},
            {"bash_cmd": "nl -ba src/scanner.py && nl -ba src/yaml_mini.py", "artifact": ("repo_all", None), "query": "parse_yaml_mapping stack pop block_lines", "token_budget": 900, "needles": ["parse_yaml_mapping", "stack.pop()"], "thought": "Reading src/yaml_mini.py confirms only a single frame is popped on dedent and blank lines in folded blocks are skipped."},
            {"bash_cmd": "cat crates/monaa-guard/src/setup.rs | head -n 480", "artifact": ("guard_src", "setup.rs:1-460"), "query": "goose config.yaml extensions", "token_budget": 550, "needles": ["goose"], "thought": "Reviewing workspace Goose YAML setup handling in setup.rs to align nested indentation expectations."},
            {"bash_cmd": "cat Cargo.lock | tail -n 600", "artifact": ("cargo_lock", (70, 210)), "query": "serde yaml toml parser", "token_budget": 500, "needles": ["toml"], "thought": "Inspecting lockfile parser dependencies to ensure standalone YAML parsing stays zero-dependency."},
            {"bash_cmd": "git show ce12e11 | head -n 480", "artifact": ("git_show", ("ce12e11", 20000)), "query": "merge_goose_yaml extensions", "token_budget": 600, "needles": ["ce12e11"], "thought": "Checking ce12e11 YAML merge tests to confirm root key preservation behavior across dedented sibling blocks."},
            {"bash_cmd": "git diff -U3 src/yaml_mini.py", "artifact": ("patch", None), "query": "_join_folded parse_yaml_mapping", "token_budget": 700, "needles": ["_join_folded", "while len(stack) > 1"], "thought": "Updated src/yaml_mini.py to unwind all deeper stack frames via while loop and preserve paragraph newlines in _join_folded."},
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("post_test", None), "needles": ["OK"], "thought": "Re-running unit tests verifies multi-level dedents return cleanly to root and folded scalar paragraphs stay intact."},
        ],
    },
    {
        "id": "task_03",
        "name": "py_lru_evict",
        "language": "python",
        "title": "Fix LRU cache update-order eviction and capacity=1 tail pointer corruption",
        "test_cmd": "python3 -m unittest discover -s tests -v",
        "problem_statement": (
            "Updating an existing key when our LRU cache is at full capacity incorrectly "
            "evicts the tail node before promoting the key, and `capacity=1` leaks tail pointers. "
            "Investigate `src/dlist.py` and `src/lru.py` and fix both bugs."
        ),
        "broken_files": {
            "src/__init__.py": '"""Doubly-linked O(1) LRU cache package."""\n',
            "src/dlist.py": '''"""Intrusive doubly-linked list node and pointer helpers."""

from __future__ import annotations


class Node:
    __slots__ = ("key", "val", "prev", "next")

    def __init__(self, key: str, val: object) -> None:
        self.key = key
        self.val = val
        self.prev: Node | None = None
        self.next: Node | None = None


class DoublyLinkedList:
    def __init__(self) -> None:
        self.head: Node | None = None
        self.tail: Node | None = None

    def push_front(self, node: Node) -> None:
        node.prev = None
        node.next = self.head
        if self.head is not None:
            self.head.prev = node
        self.head = node
        if self.tail is None:
            self.tail = node

    def unlink(self, node: Node) -> None:
        if node.prev is not None:
            node.prev.next = node.next
        else:
            self.head = node.next
        if node.next is not None:
            node.next.prev = node.prev
        elif self.head is not None:
            # BUG: leaves stale tail when node was both head and tail (single-item list)
            self.tail = node.prev
        node.prev = None
        node.next = None

    def pop_back(self) -> Node | None:
        node = self.tail
        if node is not None:
            self.unlink(node)
        return node
''',
            "src/lru.py": '''"""Fixed-capacity O(1) Least Recently Used cache."""

from __future__ import annotations
from .dlist import DoublyLinkedList, Node


class LruCache:
    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be >= 1")
        self.capacity = capacity
        self._map: dict[str, Node] = {}
        self._list = DoublyLinkedList()

    def get(self, key: str) -> object | None:
        node = self._map.get(key)
        if node is None:
            return None
        self._list.unlink(node)
        self._list.push_front(node)
        return node.val

    def put(self, key: str, val: object) -> None:
        # BUG: evicts tail BEFORE checking if key already exists in self._map
        if len(self._map) >= self.capacity:
            victim = self._list.pop_back()
            if victim is not None:
                self._map.pop(victim.key, None)
        node = self._map.get(key)
        if node is not None:
            node.val = val
            self._list.unlink(node)
            self._list.push_front(node)
            return
        fresh = Node(key, val)
        self._map[key] = fresh
        self._list.push_front(fresh)

    def keys_mru_to_lru(self) -> list[str]:
        out: list[str] = []
        cur = self._list.head
        while cur is not None:
            out.append(cur.key)
            cur = cur.next
        return out
''',
            "tests/__init__.py": "",
            "tests/test_lru.py": '''import unittest
from src.lru import LruCache


class LruTests(unittest.TestCase):
    def test_update_existing_key_at_capacity_does_not_evict(self) -> None:
        cache = LruCache(2)
        cache.put("a", 1)
        cache.put("b", 2)
        cache.put("b", 20)
        self.assertEqual(cache.get("a"), 1)
        self.assertEqual(cache.get("b"), 20)
        self.assertEqual(cache.keys_mru_to_lru(), ["b", "a"])

    def test_capacity_one_eviction_cycle(self) -> None:
        cache = LruCache(1)
        cache.put("x", 10)
        cache.put("y", 20)
        self.assertIsNone(cache.get("x"))
        self.assertEqual(cache.get("y"), 20)
        cache.put("y", 30)
        self.assertEqual(cache.get("y"), 30)
        cache.put("z", 40)
        self.assertIsNone(cache.get("y"))
        self.assertEqual(cache.get("z"), 40)

    def test_get_promotes_to_mru(self) -> None:
        cache = LruCache(2)
        cache.put("k1", 1)
        cache.put("k2", 2)
        self.assertEqual(cache.get("k1"), 1)
        cache.put("k3", 3)
        self.assertIsNone(cache.get("k2"))
        self.assertEqual(cache.get("k1"), 1)
''',
        },
        "fixed_files": {
            "src/dlist.py": '''"""Intrusive doubly-linked list node and pointer helpers."""

from __future__ import annotations


class Node:
    __slots__ = ("key", "val", "prev", "next")

    def __init__(self, key: str, val: object) -> None:
        self.key = key
        self.val = val
        self.prev: Node | None = None
        self.next: Node | None = None


class DoublyLinkedList:
    def __init__(self) -> None:
        self.head: Node | None = None
        self.tail: Node | None = None

    def push_front(self, node: Node) -> None:
        node.prev = None
        node.next = self.head
        if self.head is not None:
            self.head.prev = node
        self.head = node
        if self.tail is None:
            self.tail = node

    def unlink(self, node: Node) -> None:
        if node.prev is not None:
            node.prev.next = node.next
        else:
            self.head = node.next
        if node.next is not None:
            node.next.prev = node.prev
        else:
            self.tail = node.prev
        node.prev = None
        node.next = None

    def pop_back(self) -> Node | None:
        node = self.tail
        if node is not None:
            self.unlink(node)
        return node
''',
            "src/lru.py": '''"""Fixed-capacity O(1) Least Recently Used cache."""

from __future__ import annotations
from .dlist import DoublyLinkedList, Node


class LruCache:
    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be >= 1")
        self.capacity = capacity
        self._map: dict[str, Node] = {}
        self._list = DoublyLinkedList()

    def get(self, key: str) -> object | None:
        node = self._map.get(key)
        if node is None:
            return None
        self._list.unlink(node)
        self._list.push_front(node)
        return node.val

    def put(self, key: str, val: object) -> None:
        node = self._map.get(key)
        if node is not None:
            node.val = val
            self._list.unlink(node)
            self._list.push_front(node)
            return
        if len(self._map) >= self.capacity:
            victim = self._list.pop_back()
            if victim is not None:
                self._map.pop(victim.key, None)
        fresh = Node(key, val)
        self._map[key] = fresh
        self._list.push_front(fresh)

    def keys_mru_to_lru(self) -> list[str]:
        out: list[str] = []
        cur = self._list.head
        while cur is not None:
            out.append(cur.key)
            cur = cur.next
        return out
''',
        },
        "steps": [
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("pre_test", None), "needles": ["test_update_existing_key_at_capacity_does_not_evict", "test_capacity_one_eviction_cycle"], "thought": "Running the LRU unit tests shows updating an existing full-capacity key evicts tail prematurely and capacity=1 corrupts self.tail."},
            {"bash_cmd": "nl -ba src/dlist.py && nl -ba src/lru.py", "artifact": ("repo_all", None), "query": "unlink tail pop_back put", "token_budget": 900, "needles": ["DoublyLinkedList", "LruCache"], "thought": "Inspecting src/dlist.py and src/lru.py reveals elif self.head is not None guards tail reset wrongly and put evicts before existing-key lookup."},
            {"bash_cmd": "nl -ba crates/monaa-guard/src/schema_pin.rs | head -n 560", "artifact": ("guard_src", "schema_pin.rs:1-560"), "query": "evict capacity cache", "token_budget": 550, "needles": ["schema_pin"], "thought": "Checking workspace bounded store conventions in schema_pin.rs for consistent capacity-1 eviction guarantees."},
            # Intentional realistic tight-budget recovery step (#1 of 3):
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | head -n 950", "artifact": ("npm_lock", (0, 260)), "query": "resolve cache integrity", "token_budget": 120, "tight_recovery_step": True, "needles": [], "thought": "Scanning package-lock metadata under tight budget; calling monaa_recover_lines to confirm exact lockfile cache hash before patching LRU."},
            {"bash_cmd": "git show af712ba | head -n 520", "artifact": ("git_show", ("af712ba", 20000)), "query": "lru cache_read eviction", "token_budget": 600, "needles": ["af712ba"], "thought": "Checking af712ba cache benchmark expectations to verify LRU ordering aligns with prefix eviction behavior."},
            {"bash_cmd": "git diff -U3 src/dlist.py src/lru.py", "artifact": ("patch", None), "query": "unlink self.tail put", "token_budget": 700, "needles": ["self.tail = node.prev", "node = self._map.get(key)"], "thought": "Fixed DoublyLinkedList.unlink tail update and moved LruCache.put existing-key lookup before capacity eviction."},
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("post_test", None), "needles": ["OK"], "thought": "All three LRU unit tests pass with capacity=1 cycling and in-place promotion verified."},
        ],
    },
    {
        "id": "task_04",
        "name": "py_diff_hunk",
        "language": "python",
        "title": "Fix unified diff pure-insertion @@ -a,0 +c,d @@ offset and overlapping hunk merging",
        "test_cmd": "python3 -m unittest discover -s tests -v",
        "problem_statement": (
            "Our unified diff formatter produces invalid `@@` hunk start lines for pure "
            "insertions and fails to merge nearby edits whose context lines overlap. "
            "Fix `src/unified.py`."
        ),
        "broken_files": {
            "src/__init__.py": '"""Unified diff hunk builder and applier."""\n',
            "src/ops.py": '''"""SequenceMatcher opcode grouping helpers."""

import difflib


def compute_edit_groups(a: list[str], b: list[str], n: int = 3):
    sm = difflib.SequenceMatcher(None, a, b)
    return list(sm.get_opcodes())
''',
            "src/unified.py": '''"""Unified diff generator with GNU diff / git-compatible @@ headers."""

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
        hunks.append("\\n".join(lines))
    return hunks
''',
            "tests/__init__.py": "",
            "tests/test_unified.py": '''import unittest
from src.unified import format_range_unified, generate_hunks


class UnifiedDiffTests(unittest.TestCase):
    def test_pure_insertion_empty_range_anchor(self) -> None:
        self.assertEqual(format_range_unified(0, 0), "0,0")
        self.assertEqual(format_range_unified(4, 4), "4,0")
        self.assertEqual(format_range_unified(2, 3), "3")
        self.assertEqual(format_range_unified(1, 4), "2,3")

    def test_adjacent_changes_merge_into_single_hunk(self) -> None:
        a = [f"line {i}" for i in range(1, 11)]
        b = list(a)
        b[1] = "line 2 modified"
        b[4] = "line 5 modified"
        hunks = generate_hunks(a, b, context=3)
        self.assertEqual(len(hunks), 1)
        self.assertTrue(hunks[0].startswith("@@ -1,8 +1,8 @@"))
        self.assertIn("-line 2", hunks[0])
        self.assertIn("+line 5 modified", hunks[0])

    def test_top_of_file_insertion_header(self) -> None:
        a = []
        b = ["alpha", "beta"]
        hunks = generate_hunks(a, b, context=3)
        self.assertEqual(len(hunks), 1)
        self.assertTrue(hunks[0].startswith("@@ -0,0 +1,2 @@"))
''',
        },
        "fixed_files": {
            "src/unified.py": '''"""Unified diff generator with GNU diff / git-compatible @@ headers."""

import difflib


def format_range_unified(start: int, stop: int) -> str:
    length = stop - start
    if length == 0:
        return f"{start},0"
    beginning = start + 1
    if length == 1:
        return f"{beginning}"
    return f"{beginning},{length}"


def generate_hunks(a: list[str], b: list[str], context: int = 3) -> list[str]:
    sm = difflib.SequenceMatcher(None, a, b)
    hunks: list[str] = []
    for group in sm.get_grouped_opcodes(context):
        first, last = group[0], group[-1]
        header = (
            f"@@ -{format_range_unified(first[1], last[2])} "
            f"+{format_range_unified(first[3], last[4])} @@"
        )
        lines = [header]
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                for line in a[i1:i2]:
                    lines.append(" " + line)
                continue
            if tag in ("replace", "delete"):
                for line in a[i1:i2]:
                    lines.append("-" + line)
            if tag in ("replace", "insert"):
                for line in b[j1:j2]:
                    lines.append("+" + line)
        hunks.append("\\n".join(lines))
    return hunks
''',
        },
        "steps": [
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("pre_test", None), "needles": ["test_pure_insertion_empty_range_anchor", "test_adjacent_changes_merge_into_single_hunk"], "thought": "Unit tests fail because format_range_unified emits 1,0 on pure insertions and nearby edits emit separate unmerged hunks."},
            {"bash_cmd": "nl -ba src/ops.py && nl -ba src/unified.py", "artifact": ("repo_all", None), "query": "format_range_unified generate_hunks get_grouped_opcodes", "token_budget": 900, "needles": ["format_range_unified", "generate_hunks"], "thought": "Reading src/unified.py shows missing length == 0 anchor handling and raw get_opcodes instead of context-grouped get_grouped_opcodes."},
            {"bash_cmd": "git show 567d6b4 | head -n 520", "artifact": ("git_show", ("567d6b4", 24000)), "query": "unified diff hunk lines", "token_budget": 600, "needles": ["567d6b4"], "thought": "Inspecting real git unified diff headers in commit 567d6b4 to verify exact @@ -a,b +c,d @@ convention."},
            {"bash_cmd": "cat crates/monaa-guard/src/compactor.rs | head -n 480", "artifact": ("guard_src", "compactor.rs:1-420"), "query": "diff hunk unified context", "token_budget": 600, "needles": ["compactor"], "thought": "Checking monaa-guard diff compactor rules so hunk merging matches standard unified diff semantics."},
            {"bash_cmd": "cat Cargo.lock | head -n 560", "artifact": ("cargo_lock", (40, 180)), "query": "similar diff difflib", "token_budget": 550, "needles": ["serde_json"], "thought": "Scanning Cargo.lock dependencies before finalizing pure-stdlib SequenceMatcher grouped opcodes fix."},
            {"bash_cmd": "git diff -U3 src/unified.py", "artifact": ("patch", None), "query": "get_grouped_opcodes format_range_unified", "token_budget": 700, "needles": ["get_grouped_opcodes", "length == 0"], "thought": "Patched src/unified.py to use length == 0 anchor start and SequenceMatcher.get_grouped_opcodes(context)."},
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("post_test", None), "needles": ["OK"], "thought": "Verified all 3 unified diff hunk tests pass including empty-range insertion and overlapping context merge."},
        ],
    },
    {
        "id": "task_05",
        "name": "py_cron_matcher",
        "language": "python",
        "title": "Fix POSIX cron dom/dow union semantics and non-zero range-step offsets",
        "test_cmd": "python3 -m unittest discover -s tests -v",
        "problem_statement": (
            "Our 5-field cron evaluator enforces intersection instead of POSIX union "
            "when both day-of-month and day-of-week are constrained, and rejects valid "
            "`start-end/step` offsets such as `10-25/5`. Fix `src/fields.py` and `src/cron.py`."
        ),
        "broken_files": {
            "src/__init__.py": '"""POSIX 5-field cron schedule matcher."""\n',
            "src/fields.py": '''"""Field parsing for min, hour, dom, mon, dow expressions."""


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
''',
            "src/cron.py": '''"""Cron 5-field timestamp matcher."""

from datetime import datetime
from .fields import parse_field


class CronExpr:
    def __init__(self, spec: str) -> None:
        parts = spec.split()
        if len(parts) != 5:
            raise ValueError(f"expected 5 cron fields, got {len(parts)}")
        _, self.minutes = parse_field(parts[0], 0, 59)
        _, self.hours = parse_field(parts[1], 0, 23)
        self.dom_wild, self.doms = parse_field(parts[2], 1, 31)
        _, self.months = parse_field(parts[3], 1, 12)
        self.dow_wild, self.dows = parse_field(parts[4], 0, 6)

    def matches(self, dt: datetime) -> bool:
        if dt.minute not in self.minutes or dt.hour not in self.hours:
            return False
        if dt.month not in self.months:
            return False
        # Convert Python weekday (Mon=0..Sun=6) to POSIX dow (Sun=0..Sat=6)
        posix_dow = (dt.weekday() + 1) % 7
        # BUG 2: requires BOTH dom AND dow when neither is wildcard instead of POSIX OR
        return (dt.day in self.doms) and (posix_dow in self.dows)
''',
            "tests/__init__.py": "",
            "tests/test_cron.py": '''from datetime import datetime
import unittest
from src.cron import CronExpr
from src.fields import parse_field


class CronTests(unittest.TestCase):
    def test_range_step_anchors_at_range_start(self) -> None:
        is_wild, vals = parse_field("10-25/5", 0, 59)
        self.assertFalse(is_wild)
        self.assertEqual(sorted(vals), [10, 15, 20, 25])
        _, vals2 = parse_field("5-17/4", 0, 59)
        self.assertEqual(sorted(vals2), [5, 9, 13, 17])

    def test_posix_dom_and_dow_union_when_both_restricted(self) -> None:
        expr = CronExpr("0 9 15 * 1")  # 9:00 on 15th OR any Monday
        # 2026-06-15 is a Monday; test another non-Monday 15th (2026-04-15 is Wednesday)
        self.assertTrue(expr.matches(datetime(2026, 4, 15, 9, 0)))
        # 2026-04-20 is a Monday (not 15th)
        self.assertTrue(expr.matches(datetime(2026, 4, 20, 9, 0)))
        # 2026-04-16 is Thursday (neither 15th nor Monday)
        self.assertFalse(expr.matches(datetime(2026, 4, 16, 9, 0)))

    def test_single_day_constraint_when_other_is_wildcard(self) -> None:
        expr = CronExpr("30 14 * * 5")  # Fridays at 14:30
        self.assertTrue(expr.matches(datetime(2026, 4, 17, 14, 30)))
        self.assertFalse(expr.matches(datetime(2026, 4, 16, 14, 30)))
''',
        },
        "fixed_files": {
            "src/fields.py": '''"""Field parsing for min, hour, dom, mon, dow expressions."""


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
        for v in range(a, b + 1, step):
            values.add(v)
    return False, values
''',
            "src/cron.py": '''"""Cron 5-field timestamp matcher."""

from datetime import datetime
from .fields import parse_field


class CronExpr:
    def __init__(self, spec: str) -> None:
        parts = spec.split()
        if len(parts) != 5:
            raise ValueError(f"expected 5 cron fields, got {len(parts)}")
        _, self.minutes = parse_field(parts[0], 0, 59)
        _, self.hours = parse_field(parts[1], 0, 23)
        self.dom_wild, self.doms = parse_field(parts[2], 1, 31)
        _, self.months = parse_field(parts[3], 1, 12)
        self.dow_wild, self.dows = parse_field(parts[4], 0, 6)

    def matches(self, dt: datetime) -> bool:
        if dt.minute not in self.minutes or dt.hour not in self.hours:
            return False
        if dt.month not in self.months:
            return False
        posix_dow = (dt.weekday() + 1) % 7
        dom_hit = dt.day in self.doms
        dow_hit = posix_dow in self.dows
        if not self.dom_wild and not self.dow_wild:
            return dom_hit or dow_hit
        return dom_hit and dow_hit
''',
        },
        "steps": [
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("pre_test", None), "needles": ["test_range_step_anchors_at_range_start", "test_posix_dom_and_dow_union_when_both_restricted"], "thought": "Tests fail on non-zero step offset 5-17/4 and on POSIX union semantics when both dom and dow are restricted."},
            {"bash_cmd": "nl -ba src/fields.py && nl -ba src/cron.py", "artifact": ("repo_all", None), "query": "parse_field CronExpr dom_wild dow_wild", "token_budget": 900, "needles": ["dom_wild", "v % step == 0"], "thought": "Identified modulo step bug in src/fields.py and missing POSIX OR branch in src/cron.py."},
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | tail -n 550", "artifact": ("npm_lock", (140, 280)), "query": "cron schedule validator", "token_budget": 500, "needles": ["node_modules"], "thought": "Verified workspace dependency manifests while checking cron schedule handling conventions."},
            {"bash_cmd": "cat crates/monaa-guard/src/main.rs | head -n 450", "artifact": ("guard_src", "main.rs:1-400"), "query": "CronExpr schedule timer", "token_budget": 550, "needles": ["main"], "thought": "Confirmed CLI entrypoints do not override POSIX cron behavior before modifying src/cron.py."},
            {"bash_cmd": "git show 02ad719 | head -n 520", "artifact": ("git_show", ("02ad719", 22000)), "query": "schedule cron", "token_budget": 550, "needles": ["02ad719"], "thought": "Reviewed commit 02ad719 agent registry scheduling definitions cleanly."},
            {"bash_cmd": "git diff -U3 src/fields.py src/cron.py", "artifact": ("patch", None), "query": "range(a, b + 1, step) dom_hit or dow_hit", "token_budget": 700, "needles": ["range(a, b + 1, step)", "dom_hit or dow_hit"], "thought": "Applied range step increment and POSIX dom/dow union check in src/fields.py and src/cron.py."},
            {"bash_cmd": "python3 -m unittest discover -s tests -v", "artifact": ("post_test", None), "needles": ["OK"], "thought": "All POSIX cron matcher tests pass in under 50ms."},
        ],
    },
]
