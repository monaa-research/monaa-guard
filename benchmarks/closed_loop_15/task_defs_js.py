"""Five executable Node.js bugfix repositories and long-horizon trajectories."""

NODE_TASKS = [
    {
        "id": "task_06",
        "name": "js_jsonc_strip",
        "language": "node",
        "title": "Fix JSONC comment/trailing-comma state machine with escaped backslashes in strings",
        "test_cmd": "node --test tests/jsonc.test.mjs",
        "problem_statement": (
            "Our JSONC config parser truncates URLs and breaks when a string literal ends "
            "with an escaped backslash (`\\\\\\\\\"`) before `//` or fails on trailing commas "
            "followed by block comments. Fix `src/lexer.mjs` and `src/jsonc.mjs`."
        ),
        "broken_files": {
            "package.json": '{"name": "js-jsonc-strip", "version": "1.0.0", "type": "module"}\n',
            "src/lexer.mjs": r'''export function countPrecedingBackslashes(src, idx) {
  let count = 0;
  let k = idx - 1;
  while (k >= 0 && src[k] === "\\") {
    count += 1;
    k -= 1;
  }
  return count;
}

export function isStringTerminator(src, quoteIdx) {
  // BUG 1: checks only immediate predecessor instead of even backslash parity
  return src[quoteIdx - 1] !== "\\";
}
''',
            "src/jsonc.mjs": r'''import { isStringTerminator } from "./lexer.mjs";

export function stripJsoncCommentsAndCommas(input) {
  let out = "";
  let inString = false;
  let inLine = false;
  let inBlock = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];
    if (inLine) {
      if (ch === "\n") {
        inLine = false;
        out += ch;
      }
      continue;
    }
    if (inBlock) {
      if (ch === "*" && next === "/") {
        inBlock = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === '"' && isStringTerminator(input, i)) {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLine = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlock = true;
      i += 1;
      continue;
    }
    out += ch;
  }
  // BUG 2: fails to strip trailing comma when a comment or multiline gap sits before `}` or `]`
  return out.replace(/,\s*([}\]])/g, "$1");
}

export function parseJsonc(input) {
  return JSON.parse(stripJsoncCommentsAndCommas(input));
}
''',
            "tests/jsonc.test.mjs": r'''import test from "node:test";
import assert from "node:assert/strict";
import { parseJsonc, stripJsoncCommentsAndCommas } from "../src/jsonc.mjs";

test("preserves escaped backslash before closing quote followed by // comment", () => {
  const doc = `{
    // Windows directory path
    "winDir": "C:\\\\", // trailing path comment
    "url": "https://monaa.tech//guard", /* inline block */
    "arr": [1, 2, /* trailing */ ],
  }`;
  const parsed = parseJsonc(doc);
  assert.equal(parsed.winDir, "C:\\");
  assert.equal(parsed.url, "https://monaa.tech//guard");
  assert.deepEqual(parsed.arr, [1, 2]);
});

test("ignores comma inside string literal even before bracket", () => {
  const raw = `{"pattern": "a,]", "list": ["x", ]}`;
  const stripped = stripJsoncCommentsAndCommas(raw);
  const parsed = JSON.parse(stripped);
  assert.equal(parsed.pattern, "a,]");
  assert.deepEqual(parsed.list, ["x"]);
});

test("handles line comments inside strings cleanly", () => {
  const parsed = parseJsonc(`{"msg": "foo /* bar */ // baz"}`);
  assert.equal(parsed.msg, "foo /* bar */ // baz");
});
''',
        },
        "fixed_files": {
            "src/lexer.mjs": r'''export function countPrecedingBackslashes(src, idx) {
  let count = 0;
  let k = idx - 1;
  while (k >= 0 && src[k] === "\\") {
    count += 1;
    k -= 1;
  }
  return count;
}

export function isStringTerminator(src, quoteIdx) {
  return countPrecedingBackslashes(src, quoteIdx) % 2 === 0;
}
''',
            "src/jsonc.mjs": r'''import { isStringTerminator } from "./lexer.mjs";

export function stripJsoncCommentsAndCommas(input) {
  let noComments = "";
  let inString = false;
  let inLine = false;
  let inBlock = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];
    if (inLine) {
      if (ch === "\n") {
        inLine = false;
        noComments += ch;
      }
      continue;
    }
    if (inBlock) {
      if (ch === "*" && next === "/") {
        inBlock = false;
        i += 1;
      }
      continue;
    }
    if (inString) {
      noComments += ch;
      if (ch === '"' && isStringTerminator(input, i)) {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      noComments += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLine = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlock = true;
      i += 1;
      continue;
    }
    noComments += ch;
  }

  let out = "";
  inString = false;
  for (let i = 0; i < noComments.length; i += 1) {
    const ch = noComments[i];
    if (inString) {
      out += ch;
      if (ch === '"' && isStringTerminator(noComments, i)) {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j])) {
        j += 1;
      }
      if (noComments[j] === "}" || noComments[j] === "]") {
        continue;
      }
    }
    out += ch;
  }
  return out;
}

export function parseJsonc(input) {
  return JSON.parse(stripJsoncCommentsAndCommas(input));
}
''',
        },
        "steps": [
            {"bash_cmd": "node --test tests/jsonc.test.mjs", "artifact": ("pre_test", None), "needles": ["isStringTerminator", "jsonc.test.mjs"], "thought": "Node test run confirms escaped Windows trailing backslashes fail string termination before // comments and string-safe trailing comma stripping breaks."},
            {"bash_cmd": "nl -ba src/lexer.mjs && nl -ba src/jsonc.mjs", "artifact": ("repo_all", None), "query": "isStringTerminator countPrecedingBackslashes stripJsoncCommentsAndCommas", "token_budget": 900, "needles": ["isStringTerminator", "countPrecedingBackslashes"], "thought": "Inspecting src/lexer.mjs reveals isStringTerminator ignores countPrecedingBackslashes parity and regex comma stripping touches string contents."},
            {"bash_cmd": "cat crates/monaa-guard/src/setup.rs | sed -n '2100,2600p'", "artifact": ("guard_src", "setup.rs:2100-2600"), "query": "jsonc zed settings comments trailing comma", "token_budget": 600, "needles": ["zed"], "thought": "Cross-checking Zed JSONC preservation logic in crates/monaa-guard/src/setup.rs."},
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | sed -n '1,650p'", "artifact": ("npm_lock", (0, 220)), "query": "jsonc strip-json-comments", "token_budget": 550, "needles": ["packages"], "thought": "Reviewing workspace lockfile structure to ensure parser remains pure ESM with zero external JSONC packages."},
            {"bash_cmd": "nl -ba crates/monaa-guard/src/mcp.rs | head -n 950", "artifact": ("guard_src", "mcp.rs:1-950"), "query": "zed jsonc setup", "token_budget": 550, "needles": ["monaa_compact_payload"], "thought": "Scanning MCP tool definitions for IDE JSONC schema integration examples."},
            {"bash_cmd": "git diff -U3 src/lexer.mjs src/jsonc.mjs", "artifact": ("patch", None), "query": "countPrecedingBackslashes % 2", "token_budget": 700, "needles": ["countPrecedingBackslashes", "% 2 === 0"], "thought": "Fixed backslash parity termination in src/lexer.mjs and state-aware trailing comma omission in src/jsonc.mjs."},
            {"bash_cmd": "node --test tests/jsonc.test.mjs", "artifact": ("post_test", None), "needles": ["pass 3"], "thought": "Re-running node --test confirms all JSONC backslash, URL, and comma-in-string tests pass."},
        ],
    },
    {
        "id": "task_07",
        "name": "js_http_chunked",
        "language": "node",
        "title": "Fix HTTP/1.1 chunked transfer-encoding semicolon extensions and split-CRLF state transitions",
        "test_cmd": "node --test tests/chunked.test.mjs",
        "problem_statement": (
            "Our incremental HTTP/1.1 chunked body decoder crashes when chunk size headers "
            "carry extensions (`5;name=val`) and misaligns when packet boundaries split across "
            "trailing `\\r\\n`. Fix `src/hex.mjs` and `src/chunked.mjs`."
        ),
        "broken_files": {
            "package.json": '{"name": "js-http-chunked", "version": "1.0.0", "type": "module"}\n',
            "src/hex.mjs": r'''export function parseChunkSizeLine(line) {
  // BUG 1: rejects chunk extensions such as `5;ext=1` and invalid empty prefix
  if (!/^[0-9a-fA-F]+$/.test(line.trim())) {
    throw new Error(`Invalid chunk size: ${line}`);
  }
  return Number.parseInt(line.trim(), 16);
}
''',
            "src/chunked.mjs": r'''import { parseChunkSizeLine } from "./hex.mjs";

export class ChunkedDecoder {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.chunks = [];
    this.done = false;
    this.expecting = "size";
    this.remaining = 0;
  }

  push(data) {
    if (this.done) return;
    this.buf = Buffer.concat([this.buf, Buffer.from(data)]);
    while (true) {
      if (this.expecting === "size") {
        const crlf = this.buf.indexOf("\r\n");
        if (crlf === -1) break;
        const line = this.buf.subarray(0, crlf).toString("ascii");
        this.buf = this.buf.subarray(crlf + 2);
        const sz = parseChunkSizeLine(line);
        if (sz === 0) {
          this.expecting = "trailers";
        } else {
          this.remaining = sz;
          this.expecting = "data";
        }
      } else if (this.expecting === "data") {
        if (this.buf.length < this.remaining) break;
        this.chunks.push(this.buf.subarray(0, this.remaining));
        // BUG 2: assumes CRLF is already present in buf and blindly drops 2 bytes
        this.buf = this.buf.subarray(this.remaining + 2);
        this.remaining = 0;
        this.expecting = "size";
      } else if (this.expecting === "trailers") {
        // BUG 3: ignores trailer lines and only checks buffer start for `\r\n`
        this.done = true;
        break;
      }
    }
  }

  text() {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}
''',
            "tests/chunked.test.mjs": r'''import test from "node:test";
import assert from "node:assert/strict";
import { ChunkedDecoder } from "../src/chunked.mjs";

test("decodes chunk extensions and single-byte TCP splits cleanly", () => {
  const wire = Buffer.from("5;ext=1;q=0.5\r\nhello\r\n6;meta\r\n world\r\n0;last=yes\r\nX-Trace: abc\r\n\r\n");
  const dec = new ChunkedDecoder();
  for (let i = 0; i < wire.length; i += 1) {
    dec.push(wire.subarray(i, i + 1));
  }
  assert.equal(dec.done, true);
  assert.equal(dec.text(), "hello world");
});

test("remains incomplete until final trailer CRLF arrives", () => {
  const dec = new ChunkedDecoder();
  dec.push("3\r\nabc\r\n0\r\n");
  assert.equal(dec.done, false);
  dec.push("\r\n");
  assert.equal(dec.done, true);
  assert.equal(dec.text(), "abc");
});

test("rejects corrupted non-CRLF after chunk body", () => {
  const dec = new ChunkedDecoder();
  assert.throws(() => dec.push("2\r\nhiXX0\r\n\r\n"), /Expected CRLF/);
});
''',
        },
        "fixed_files": {
            "src/hex.mjs": r'''export function parseChunkSizeLine(line) {
  const semi = line.indexOf(";");
  const sizePart = (semi === -1 ? line : line.slice(0, semi)).trim();
  if (!/^[0-9a-fA-F]+$/.test(sizePart)) {
    throw new Error(`Invalid chunk size: ${line}`);
  }
  return Number.parseInt(sizePart, 16);
}
''',
            "src/chunked.mjs": r'''import { parseChunkSizeLine } from "./hex.mjs";

export class ChunkedDecoder {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.chunks = [];
    this.done = false;
    this.expecting = "size";
    this.remaining = 0;
  }

  push(data) {
    if (this.done) return;
    this.buf = Buffer.concat([this.buf, Buffer.from(data)]);
    while (!this.done) {
      if (this.expecting === "size") {
        const crlf = this.buf.indexOf("\r\n");
        if (crlf === -1) break;
        const line = this.buf.subarray(0, crlf).toString("ascii");
        this.buf = this.buf.subarray(crlf + 2);
        const sz = parseChunkSizeLine(line);
        if (sz === 0) {
          this.expecting = "trailers";
        } else {
          this.remaining = sz;
          this.expecting = "data";
        }
      } else if (this.expecting === "data") {
        if (this.buf.length < this.remaining + 2) break;
        if (this.buf[this.remaining] !== 13 || this.buf[this.remaining + 1] !== 10) {
          throw new Error("Expected CRLF after chunk payload");
        }
        this.chunks.push(this.buf.subarray(0, this.remaining));
        this.buf = this.buf.subarray(this.remaining + 2);
        this.remaining = 0;
        this.expecting = "size";
      } else if (this.expecting === "trailers") {
        const crlf = this.buf.indexOf("\r\n");
        if (crlf === -1) break;
        const trailerLine = this.buf.subarray(0, crlf);
        this.buf = this.buf.subarray(crlf + 2);
        if (trailerLine.length === 0) {
          this.done = true;
          break;
        }
      }
    }
  }

  text() {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}
''',
        },
        "steps": [
            {"bash_cmd": "node --test tests/chunked.test.mjs", "artifact": ("pre_test", None), "needles": ["Invalid chunk size", "remains incomplete"], "thought": "HTTP chunked decoder fails on semicolon chunk extensions, prematurely finishes without trailer CRLF, and fails split CRLF checks."},
            {"bash_cmd": "nl -ba src/hex.mjs && nl -ba src/chunked.mjs", "artifact": ("repo_all", None), "query": "parseChunkSizeLine ChunkedDecoder trailers", "token_budget": 900, "needles": ["parseChunkSizeLine", "expecting"], "thought": "Identified unstripped `;` extension in src/hex.mjs and unchecked `remaining + 2` buffer slice + missing trailer loop in src/chunked.mjs."},
            {"bash_cmd": "cat crates/monaa-guard/src/wrap.rs | head -n 480", "artifact": ("guard_src", "wrap.rs:1-420"), "query": "chunked http header transfer-encoding", "token_budget": 550, "needles": ["wrap"], "thought": "Inspecting monaa-guard HTTP wire proxy framing in wrap.rs to verify chunked header/trailer semantics."},
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | sed -n '651,1450p'", "artifact": ("npm_lock", (200, 420)), "query": "http parser chunked stream", "token_budget": 500, "needles": ["integrity"], "thought": "Scanning package-lock to confirm pure Node Buffer state machine stays zero-dependency."},
            {"bash_cmd": "git show f239f96 | head -n 520", "artifact": ("git_show", ("f239f96", 20000)), "query": "stdio transport json-rpc chunked", "token_budget": 550, "needles": ["f239f96"], "thought": "Checking f239f96 framing logic in the Node SDK transport layer."},
            {"bash_cmd": "git diff -U3 src/hex.mjs src/chunked.mjs", "artifact": ("patch", None), "query": "remaining + 2 trailerLine Expected CRLF", "token_budget": 700, "needles": ["this.remaining + 2", "trailerLine"], "thought": "Applied semicolon stripping in src/hex.mjs and split-CRLF / trailer-termination guards in src/chunked.mjs."},
            {"bash_cmd": "node --test tests/chunked.test.mjs", "artifact": ("post_test", None), "needles": ["pass 3"], "thought": "Verified 1-byte TCP split decoding with extensions and trailers passes all 3 tests."},
        ],
    },
    {
        "id": "task_08",
        "name": "js_semver_range",
        "language": "node",
        "title": "Fix SemVer ^0.0.x caret bounds and pre-release numeric identifier ordering",
        "test_cmd": "node --test tests/semver.test.mjs",
        "problem_statement": (
            "Our SemVer range matcher treats `^0.0.3` like `^0.1.0` allowing breaking `0.0.4`, "
            "orders `1.0.0-alpha.10` before `1.0.0-alpha.2` via string sort, and compares "
            "`1.0.0-rc.1 > 1.0.0`. Fix `src/parse.mjs` and `src/range.mjs`."
        ),
        "broken_files": {
            "package.json": '{"name": "js-semver-range", "version": "1.0.0", "type": "module"}\n',
            "src/parse.mjs": r'''export function parseSemver(ver) {
  const clean = ver.trim().replace(/^v/, "").split("+")[0];
  const dash = clean.indexOf("-");
  const core = dash === -1 ? clean : clean.slice(0, dash);
  const pre = dash === -1 ? [] : clean.slice(dash + 1).split(".");
  const [maj, min, pat] = core.split(".").map((n) => Number(n));
  return { major: maj, minor: min, patch: pat, pre };
}

export function compareSemver(aStr, bStr) {
  const a = typeof aStr === "string" ? parseSemver(aStr) : aStr;
  const b = typeof bStr === "string" ? parseSemver(bStr) : bStr;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  // BUG 1: sorts empty pre (normal release) BEFORE pre-release, and uses lexicographic sort on digits
  if (a.pre.length !== b.pre.length) return a.pre.length - b.pre.length;
  for (let i = 0; i < a.pre.length; i += 1) {
    if (a.pre[i] !== b.pre[i]) return a.pre[i] < b.pre[i] ? -1 : 1;
  }
  return 0;
}
''',
            "src/range.mjs": r'''import { compareSemver, parseSemver } from "./parse.mjs";

export function caretUpperBound(base) {
  if (base.major > 0) return { major: base.major + 1, minor: 0, patch: 0, pre: [] };
  // BUG 2: forgets major===0 && minor===0 pins exact patch upper bound
  return { major: 0, minor: base.minor + 1, patch: 0, pre: [] };
}

export function satisfiesCaret(version, rangeExpr) {
  if (!rangeExpr.startsWith("^")) {
    return compareSemver(version, rangeExpr) === 0;
  }
  const v = parseSemver(version);
  const base = parseSemver(rangeExpr.slice(1));
  if (v.pre.length > 0 && (v.major !== base.major || v.minor !== base.minor || v.patch !== base.patch)) {
    return false;
  }
  const upper = caretUpperBound(base);
  return compareSemver(v, base) >= 0 && compareSemver(v, upper) < 0;
}
''',
            "tests/semver.test.mjs": r'''import test from "node:test";
import assert from "node:assert/strict";
import { compareSemver } from "../src/parse.mjs";
import { satisfiesCaret } from "../src/range.mjs";

test("release precedes nothing and pre-release is lower than release", () => {
  assert.ok(compareSemver("1.0.0-rc.1", "1.0.0") < 0);
  assert.ok(compareSemver("1.0.0", "1.0.0-rc.1") > 0);
  assert.equal(compareSemver("1.0.0", "1.0.0"), 0);
});

test("numeric pre-release identifiers compare numerically", () => {
  assert.ok(compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10") < 0);
  assert.ok(compareSemver("1.0.0-alpha.1", "1.0.0-alpha.beta") < 0);
});

test("^0.0.3 pins exact 0.0.3 and rejects 0.0.4 while ^0.3.1 allows 0.3.2", () => {
  assert.equal(satisfiesCaret("0.0.3", "^0.0.3"), true);
  assert.equal(satisfiesCaret("0.0.4", "^0.0.3"), false);
  assert.equal(satisfiesCaret("0.3.2", "^0.3.1"), true);
  assert.equal(satisfiesCaret("0.4.0", "^0.3.1"), false);
});
''',
        },
        "fixed_files": {
            "src/parse.mjs": r'''export function parseSemver(ver) {
  const clean = ver.trim().replace(/^v/, "").split("+")[0];
  const dash = clean.indexOf("-");
  const core = dash === -1 ? clean : clean.slice(0, dash);
  const pre = dash === -1 ? [] : clean.slice(dash + 1).split(".");
  const [maj, min, pat] = core.split(".").map((n) => Number(n));
  return { major: maj, minor: min, patch: pat, pre };
}

function cmpPreId(x, y) {
  const xNum = /^\d+$/.test(x);
  const yNum = /^\d+$/.test(y);
  if (xNum && yNum) return Number(x) - Number(y);
  if (xNum !== yNum) return xNum ? -1 : 1;
  return x === y ? 0 : x < y ? -1 : 1;
}

export function compareSemver(aStr, bStr) {
  const a = typeof aStr === "string" ? parseSemver(aStr) : aStr;
  const b = typeof bStr === "string" ? parseSemver(bStr) : bStr;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.pre.length === 0 && b.pre.length === 0) return 0;
  if (a.pre.length === 0) return 1;
  if (b.pre.length === 0) return -1;
  const n = Math.min(a.pre.length, b.pre.length);
  for (let i = 0; i < n; i += 1) {
    const c = cmpPreId(a.pre[i], b.pre[i]);
    if (c !== 0) return c;
  }
  return a.pre.length - b.pre.length;
}
''',
            "src/range.mjs": r'''import { compareSemver, parseSemver } from "./parse.mjs";

export function caretUpperBound(base) {
  if (base.major > 0) return { major: base.major + 1, minor: 0, patch: 0, pre: [] };
  if (base.minor > 0) return { major: 0, minor: base.minor + 1, patch: 0, pre: [] };
  return { major: 0, minor: 0, patch: base.patch + 1, pre: [] };
}

export function satisfiesCaret(version, rangeExpr) {
  if (!rangeExpr.startsWith("^")) {
    return compareSemver(version, rangeExpr) === 0;
  }
  const v = parseSemver(version);
  const base = parseSemver(rangeExpr.slice(1));
  if (v.pre.length > 0 && (v.major !== base.major || v.minor !== base.minor || v.patch !== base.patch)) {
    return false;
  }
  const upper = caretUpperBound(base);
  return compareSemver(v, base) >= 0 && compareSemver(v, upper) < 0;
}
''',
        },
        "steps": [
            {"bash_cmd": "node --test tests/semver.test.mjs", "artifact": ("pre_test", None), "needles": ["compareSemver", "0.0.4"], "thought": "Semver tests fail across pre-release precedence, numeric pre-id ordering, and ^0.0.3 upper bounds."},
            {"bash_cmd": "nl -ba src/parse.mjs && nl -ba src/range.mjs", "artifact": ("repo_all", None), "query": "compareSemver caretUpperBound pre", "token_budget": 900, "needles": ["compareSemver", "caretUpperBound"], "thought": "Reading src/parse.mjs and src/range.mjs exposes empty-pre comparison inversion and missing minor===0 guard."},
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | sed -n '1451,2300p'", "artifact": ("npm_lock", (400, 620)), "query": "semver version caret range", "token_budget": 550, "needles": ["version"], "thought": "Inspecting real npm package-lock semver constraints to confirm range compatibility."},
            {"bash_cmd": "cat Cargo.lock | head -n 680", "artifact": ("cargo_lock", (120, 300)), "query": "semver version cargo", "token_budget": 550, "needles": ["version"], "thought": "Checking Cargo.lock semver compatibility across workspace packages."},
            {"bash_cmd": "git show a33ee86 | head -n 480", "artifact": ("git_show", ("a33ee86", 18000)), "query": "0.3.1 semver bump_version", "token_budget": 550, "needles": ["a33ee86"], "thought": "Confirming repository version bump conventions in commit a33ee86."},
            {"bash_cmd": "git diff -U3 src/parse.mjs src/range.mjs", "artifact": ("patch", None), "query": "cmpPreId caretUpperBound", "token_budget": 700, "needles": ["cmpPreId", "base.minor > 0"], "thought": "Implemented SemVer 2.0.0 section 11 pre-release comparator and ^0.0.x patch pinning."},
            {"bash_cmd": "node --test tests/semver.test.mjs", "artifact": ("post_test", None), "needles": ["pass 3"], "thought": "All SemVer precedence and caret upper-bound tests pass cleanly."},
        ],
    },
    {
        "id": "task_09",
        "name": "js_csv_rfc4180",
        "language": "node",
        "title": "Fix RFC 4180 multiline quoted fields and doubled-quote unescaping in CSV parser",
        "test_cmd": "node --test tests/csv.test.mjs",
        "problem_statement": (
            "Our CSV parser corrupts rows whenever a quoted cell contains an embedded newline "
            "or escaped doubled quotes (`\"\"`). Replace naive line splitting in `src/csv.mjs` "
            "with an RFC 4180 state machine."
        ),
        "broken_files": {
            "package.json": '{"name": "js-csv-rfc4180", "version": "1.0.0", "type": "module"}\n',
            "src/dialect.mjs": r'''export const DEFAULT_DIALECT = {
  delimiter: ",",
  quoteChar: '"',
};
''',
            "src/csv.mjs": r'''import { DEFAULT_DIALECT } from "./dialect.mjs";

export function parseCsv(text, dialect = DEFAULT_DIALECT) {
  const rows = [];
  // BUG: splits on \n blindly before tracking open/closed quotes
  for (const line of text.split(/\r?\n/)) {
    if (line === "") continue;
    rows.push(line.split(dialect.delimiter).map((cell) => cell.replace(/^"|"$/g, "")));
  }
  return rows;
}
''',
            "tests/csv.test.mjs": r'''import test from "node:test";
import assert from "node:assert/strict";
import { parseCsv } from "../src/csv.mjs";

test("parses multiline quoted cell with CRLF and escaped double quotes", () => {
  const input = 'id,note,cost\r\n1,"Line A\nLine ""B"" inside",42.5\r\n2,"ok, fine",0\r\n';
  const rows = parseCsv(input);
  assert.deepEqual(rows, [
    ["id", "note", "cost"],
    ["1", 'Line A\nLine "B" inside', "42.5"],
    ["2", "ok, fine", "0"],
  ]);
});

test("preserves empty fields accurately", () => {
  const rows = parseCsv('a,,""\n,,');
  assert.deepEqual(rows, [
    ["a", "", ""],
    ["", "", ""],
  ]);
});
''',
        },
        "fixed_files": {
            "src/csv.mjs": r'''import { DEFAULT_DIALECT } from "./dialect.mjs";

export function parseCsv(text, dialect = DEFAULT_DIALECT) {
  if (!text) return [];
  const delim = dialect.delimiter;
  const quote = dialect.quoteChar;
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === quote) {
        if (text[i + 1] === quote) {
          field += quote;
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === quote && field === "") {
      inQuotes = true;
    } else if (ch === delim) {
      row.push(field);
      field = "";
    } else if (ch === "\r" && text[i + 1] === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 1;
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}
''',
        },
        "steps": [
            {"bash_cmd": "node --test tests/csv.test.mjs", "artifact": ("pre_test", None), "needles": ["parses multiline quoted cell", "preserves empty fields"], "thought": "Tests show pre-splitting on newlines breaks embedded multiline quotes and leaves doubled quotes unescaped."},
            {"bash_cmd": "nl -ba src/dialect.mjs && nl -ba src/csv.mjs", "artifact": ("repo_all", None), "query": "parseCsv DEFAULT_DIALECT quoteChar", "token_budget": 900, "needles": ["parseCsv", "DEFAULT_DIALECT"], "thought": "Inspecting src/csv.mjs confirms naive split(/\\r?\\n/) and regex quote trim must be replaced by a character scanner."},
            # Intentional realistic tight-budget recovery step (#2 of 3):
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | sed -n '1200,2400p'", "artifact": ("npm_lock", (110, 220)), "query": "csv parser rfc4180 dialect", "token_budget": 110, "tight_recovery_step": True, "needles": [], "thought": "Tight-budget inspection truncated package integrity metadata; invoking monaa_recover_lines to verify export manifest before finalizing CSV scanner."},
            {"bash_cmd": "cat crates/monaa-guard/src/audit.rs | head -n 480", "artifact": ("guard_src", "audit.rs:1-420"), "query": "jsonl csv quote parse", "token_budget": 600, "needles": ["audit"], "thought": "Checking streaming JSONL/log parsing boundaries in audit.rs for CRLF vs LF consistency."},
            {"bash_cmd": "nl -ba crates/monaa-guard/src/mcp.rs | sed -n '951,1950p'", "artifact": ("guard_src", "mcp.rs:951-1950"), "query": "csv export workbench", "token_budget": 550, "needles": ["monaa_compact_payload"], "thought": "Reviewing structured MCP payload handling for CSV/tabular serialization boundaries."},
            {"bash_cmd": "git diff -U3 src/csv.mjs", "artifact": ("patch", None), "query": "inQuotes quoteChar delim", "token_budget": 700, "needles": ["inQuotes", "text[i + 1] === quote"], "thought": "Implemented full RFC 4180 character-level scanner in src/csv.mjs supporting multiline quoted cells and empty trailing rows."},
            {"bash_cmd": "node --test tests/csv.test.mjs", "artifact": ("post_test", None), "needles": ["pass 2"], "thought": "Verified both multiline CRLF CSV and empty-cell edge case tests pass."},
        ],
    },
    {
        "id": "task_10",
        "name": "js_ansi_clean",
        "language": "node",
        "title": "Fix OSC hyperlink/ST sequence stripping and carriage-return line overwrite resolver",
        "test_cmd": "node --test tests/ansi.test.mjs",
        "problem_statement": (
            "Our terminal log cleaner leaves OSC 8/0 hyperlinks (ending in BEL `\\x07` or ST `\\x1b\\\\`) "
            "behind and fails to apply `\\r` carriage-return progress-bar overwrites per line. "
            "Fix `src/esc.mjs` and `src/clean.mjs`."
        ),
        "broken_files": {
            "package.json": '{"name": "js-ansi-clean", "version": "1.0.0", "type": "module"}\n',
            "src/esc.mjs": r'''export function stripAnsiSequences(text) {
  // BUG 1: strips CSI (`\x1b[...`) only; leaks OSC (`\x1b]...BEL/ST`)
  return text.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "");
}
''',
            "src/clean.mjs": r'''import { stripAnsiSequences } from "./esc.mjs";

export function cleanTerminalLog(raw) {
  const noEsc = stripAnsiSequences(raw);
  // BUG 2: deletes `\r` blindly instead of discarding overwritten prefix before final `\r` on each line
  return noEsc.replace(/\r/g, "");
}
''',
            "tests/ansi.test.mjs": r'''import test from "node:test";
import assert from "node:assert/strict";
import { cleanTerminalLog } from "../src/clean.mjs";

test("strips OSC hyperlinks with BEL and ST terminators alongside CSI colors", () => {
  const log = "\x1b[32mPASS\x1b[0m \x1b]8;;https://monaa.tech\x07monaa.tech\x1b]8;;\x07 \x1b]0;Build Title\x1b\\done";
  assert.equal(cleanTerminalLog(log), "PASS monaa.tech done");
});

test("resolves carriage-return progress overwrites keeping final frame per line", () => {
  const log = "Compiling 10%\rCompiling 55%\rCompiling 100% done\nNext step\r\nFinal";
  assert.equal(cleanTerminalLog(log), "Compiling 100% done\nNext step\nFinal");
});
''',
        },
        "fixed_files": {
            "src/esc.mjs": r'''export function stripAnsiSequences(text) {
  const noOsc = text.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "");
  return noOsc.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "");
}
''',
            "src/clean.mjs": r'''import { stripAnsiSequences } from "./esc.mjs";

export function cleanTerminalLog(raw) {
  const noEsc = stripAnsiSequences(raw).replace(/\r\n/g, "\n");
  return noEsc
    .split("\n")
    .map((line) => {
      const lastCr = line.lastIndexOf("\r");
      return lastCr === -1 ? line : line.slice(lastCr + 1);
    })
    .join("\n");
}
''',
        },
        "steps": [
            {"bash_cmd": "node --test tests/ansi.test.mjs", "artifact": ("pre_test", None), "needles": ["strips OSC hyperlinks", "resolves carriage-return"], "thought": "Tests confirm OSC hyperlinks bleed through stripAnsiSequences and \\r overwrites concatenate intermediate percentages."},
            {"bash_cmd": "nl -ba src/esc.mjs && nl -ba src/clean.mjs", "artifact": ("repo_all", None), "query": "stripAnsiSequences cleanTerminalLog lastIndexOf", "token_budget": 900, "needles": ["stripAnsiSequences", "cleanTerminalLog"], "thought": "Reading src/esc.mjs and src/clean.mjs shows missing OSC pattern and missing CRLF vs CR overwrite resolution."},
            {"bash_cmd": "cat crates/monaa-guard/src/compactor.rs | sed -n '421,920p'", "artifact": ("guard_src", "compactor.rs:421-900"), "query": "ansi escape strip progress", "token_budget": 550, "needles": ["compactor"], "thought": "Checking monaa-guard compactor ANSI log scrubber rules to verify BEL/ST and CR behavior."},
            {"bash_cmd": "cat Cargo.lock | sed -n '500,1150p'", "artifact": ("cargo_lock", (90, 240)), "query": "anstream ansi strip", "token_budget": 500, "needles": ["anstream"], "thought": "Inspecting workspace Cargo.lock ANSI crates for framing consistency."},
            {"bash_cmd": "git show 347a030 && git show 1fa0737 | head -n 450", "artifact": ("git_show", ("1fa0737", 20000)), "query": "log strip terminal", "token_budget": 550, "needles": ["1fa0737"], "thought": "Checking commit 1fa0737 log output verification criteria."},
            {"bash_cmd": "git diff -U3 src/esc.mjs src/clean.mjs", "artifact": ("patch", None), "query": "lastIndexOf noOsc", "token_budget": 700, "needles": ["noOsc", "lastIndexOf"], "thought": "Added OSC BEL/ST regex removal in src/esc.mjs and linewise CR last-frame resolution in src/clean.mjs."},
            {"bash_cmd": "node --test tests/ansi.test.mjs", "artifact": ("post_test", None), "needles": ["pass 2"], "thought": "Verified both OSC hyperlink stripping and carriage-return overwrite resolution tests pass."},
        ],
    },
]
