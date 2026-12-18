import test from "node:test";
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
