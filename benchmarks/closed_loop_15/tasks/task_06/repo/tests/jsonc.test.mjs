import test from "node:test";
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
