import test from "node:test";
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
