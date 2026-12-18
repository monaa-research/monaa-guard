import test from "node:test";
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
